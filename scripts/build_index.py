#!/usr/bin/env python3
"""
Manual F-Droid index generator (no fdroidserver required)

Generates a minimal, client-compatible index-v1.json from APKs in repo/ and
optionally packs/signs index-v1.jar if JDK tools are available.

Outputs:
- repo/index-v1.json
- repo/index-v1.jar (unsigned by default; signed if configured)

Environment (optional):
- REPO_URL: Base URL of the repo (defaults to apps.json.repo_config.url)
- SIGN_INDEX: '1' to attempt signing index-v1.jar with jarsigner
- KEYSTORE: path to PKCS12/JKS keystore (default: keystore.p12 in project root)
- STOREPASS: keystore password (default: 'fdroid')
- KEYPASS: key password (default: 'fdroid')
- KEYALIAS: key alias (default: 'fdroid')
"""

import json
import os
import sys
import time
import hashlib
import zipfile
import subprocess
import requests
from pathlib import Path
from io import BytesIO

try:
    from PIL import Image  # type: ignore
except Exception:
    Image = None

# Optional analyzers
try:  # primary robust analyzer
    from androguard.core.bytecodes.apk import APK as AndroAPK  # type: ignore
    from androguard.core.bytecodes.axml import AXMLPrinter  # type: ignore
except Exception:
    AndroAPK = None
    AXMLPrinter = None
try:  # fallback lightweight analyzer
    from apkutils2 import APK as ApkutilsAPK  # type: ignore
except Exception:
    ApkutilsAPK = None

ROOT = Path(__file__).resolve().parent.parent
REPO_DIR = ROOT / "repo"
ICONS_DIR = ROOT / "icons"  # legacy, not used in final index
APPS_JSON = ROOT / "apps.json"

# F-Droid standard icon density folders (inside repo/)
ICON_DENSITIES = [120, 160, 240, 320, 480, 640]


def now_ms() -> int:
    return int(time.time() * 1000)


def load_repo_config():
    cfg = {"repo_config": {}}
    if APPS_JSON.exists():
        with open(APPS_JSON, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    return cfg.get("repo_config", {})


def load_apps_definitions():
    """Return list of app definitions from apps.json (may be empty)."""
    if not APPS_JSON.exists():
        return []
    try:
        with open(APPS_JSON, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data.get("apps", []) or []
    except Exception:
        return []


def build_app_matchers(apps_defs):
    """Build matcher entries with enriched pattern tokens and weights.

    For each app we derive:
      - repo slug tokens (split on non-alnum)
      - compact forms (joined words)
      - name word tokens
      - combined compact name+repo tokens

    Each pattern is stored with a computed weight: base = length; subtract penalty for generic words.
    Generic tokens (common words) have reduced importance.
    """
    import re as _re

    generic = {"manager", "app", "android", "lite", "plus"}
    matchers = []
    for app in apps_defs:
        name = app.get("name", "")
        repo = app.get("repo", "")
        repo_slug_raw = repo.split("/")[-1] if repo else ""
        repo_slug = repo_slug_raw.lower()

        # Break into word tokens
        name_words = [w for w in _re.split(r"[^a-zA-Z0-9]+", name.lower()) if w]
        repo_words = [w for w in _re.split(r"[^a-zA-Z0-9]+", repo_slug) if w]

        # Compact forms
        name_compact = _re.sub(r"[^a-z0-9]", "", name.lower())
        repo_compact = _re.sub(r"[^a-z0-9]", "", repo_slug)
        combined_compact = (
            (name_compact + repo_compact) if name_compact and repo_compact else None
        )
        name_repo_compact = (
            (repo_compact + name_compact) if name_compact and repo_compact else None
        )

        raw_patterns = set(
            name_words
            + repo_words
            + [name_compact, repo_compact, combined_compact, name_repo_compact]
        )
        raw_patterns.discard("")

        patterns = []
        for p in raw_patterns:
            if not p:
                continue
            weight = len(p)
            if p in generic:
                weight -= 3
            # Favor longer specific patterns strongly
            if len(p) >= 8:
                weight += 5
            patterns.append({"token": p, "weight": weight})

        # Sort patterns by descending weight
        patterns.sort(key=lambda x: x["weight"], reverse=True)
        matchers.append({"config": app, "patterns": patterns})
    return matchers


def match_app_config(apk_name: str, package_name: str, matchers):
    """Score-based heuristic: return app config with highest pattern weight matched in either package name or APK filename.

    Apply overlap ratio threshold to avoid weak/generic matches.
    """
    apk_lower = apk_name.lower()
    pkg_lower = (package_name or "").lower()
    best = None
    best_score = -1
    for m in matchers:
        cfg = m["config"]
        for pat in m["patterns"]:
            token = pat["token"].lower()
            if not token:
                continue
            # Require minimum length for matching except if very specific (>=8 chars) or contains 'su'
            if len(token) < 3:
                continue
            found_in = None
            if token in pkg_lower:
                found_in = "pkg"
            elif token in apk_lower:
                found_in = "apk"
            if not found_in:
                continue
            # Overlap ratio: length(token)/max(len(pkg_lower), len(apk_lower)) is too low for filtering generic; use presence + weight
            score = pat["weight"]
            # Slight bonus if found in package name versus filename
            if found_in == "pkg":
                score += 2
            # Penalize if token is overly generic
            if token in {"manager", "lite", "plus"}:
                score -= 4
            if score > best_score:
                best_score = score
                best = cfg
    return best


def list_apks():
    REPO_DIR.mkdir(exist_ok=True)
    return sorted([p for p in REPO_DIR.glob("*.apk") if p.is_file()])


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


DEBUG_ANALYZER = os.environ.get("ANALYZER_DEBUG") == "1"
FORCE_ANALYZER = os.environ.get("FORCE_ANALYZER")  # 'androguard' | 'apkutils'


def _debug(msg):
    if DEBUG_ANALYZER:
        print(f"[analyzer] {msg}")


def analyze_apk(apk_path: Path):
    """Extract metadata using androguard first, fallback to apkutils2, then manual ZIP scan.
    Returns dict with keys: packageName, versionName, versionCode, minSdkVersion, targetSdkVersion, label,
    permissions (list), nativecode (list).
    """
    info = {
        "packageName": None,
        "versionName": None,
        "versionCode": None,
        "minSdkVersion": None,
        "targetSdkVersion": None,
        "label": None,
        "permissions": [],
        "nativecode": [],
    }

    # Try androguard for high quality structured data unless forced to apkutils
    if (FORCE_ANALYZER in (None, "androguard")) and AndroAPK is not None:
        try:
            a = AndroAPK(apk_path.as_posix())
            info["packageName"] = a.get_package() or info["packageName"]
            info["versionCode"] = a.get_androidversion_code() or info["versionCode"]
            info["versionName"] = a.get_androidversion_name() or info["versionName"]
            info["minSdkVersion"] = a.get_min_sdk_version() or info["minSdkVersion"]
            info["targetSdkVersion"] = (
                a.get_target_sdk_version() or info["targetSdkVersion"]
            )
            perms = a.get_permissions() or []
            info["permissions"].extend(perms)
            try:
                label = a.get_app_name()
            except Exception:
                label = None
            if label:
                info["label"] = label
            _debug(
                "androguard extracted: pkg=%s vName=%s vCode=%s"
                % (info["packageName"], info["versionName"], info["versionCode"])
            )
        except Exception as e:
            _debug(f"androguard failed: {e}")
    elif FORCE_ANALYZER == "androguard" and AndroAPK is None:
        _debug("FORCE_ANALYZER=androguard set but androguard unavailable")

    # Fallback to apkutils2 if critical fields missing
    need_fallback = any(
        info[k] in (None, "", 0) for k in ["packageName", "versionCode", "versionName"]
    )
    if (
        (FORCE_ANALYZER in (None, "apkutils"))
        and need_fallback
        and ApkutilsAPK is not None
    ):
        try:
            ap = ApkutilsAPK(apk_path.as_posix())
            try:
                man = ap.get_manifest()
            except Exception:
                man = None
            if man and isinstance(man, dict):
                root = man.get("manifest") or man
                attrs = root if isinstance(root, dict) else {}

                def gat(d, k):
                    return (
                        d.get("@" + k)
                        or d.get(k)
                        or d.get("android:" + k)
                        or d.get("@android:" + k)
                    )

                if info["packageName"] is None:
                    info["packageName"] = gat(attrs, "package") or info["packageName"]
                vcode = gat(attrs, "versionCode")
                vname = gat(attrs, "versionName")
                if info["versionCode"] is None and vcode is not None:
                    try:
                        info["versionCode"] = int(str(vcode))
                    except Exception:
                        pass
                if info["versionName"] is None and vname is not None:
                    info["versionName"] = str(vname)
                uses_sdk = attrs.get("uses-sdk")
                if isinstance(uses_sdk, dict):
                    info["minSdkVersion"] = info["minSdkVersion"] or gat(
                        uses_sdk, "minSdkVersion"
                    )
                    info["targetSdkVersion"] = info["targetSdkVersion"] or gat(
                        uses_sdk, "targetSdkVersion"
                    )
                up = attrs.get("uses-permission")
                perms_collected = []
                if isinstance(up, list):
                    for p in up:
                        if isinstance(p, dict):
                            name = gat(p, "name")
                            if name:
                                perms_collected.append(name)
                elif isinstance(up, dict):
                    name = gat(up, "name")
                    if name:
                        perms_collected.append(name)
                if perms_collected:
                    info["permissions"].extend(perms_collected)
            # Label fallback
            if info["label"] is None:
                try:
                    lbl = ap.get_app_name()
                    if lbl:
                        info["label"] = str(lbl)
                except Exception:
                    pass
            _debug(
                "apkutils fallback extracted: pkg=%s vName=%s vCode=%s"
                % (info["packageName"], info["versionName"], info["versionCode"])
            )
        except Exception:
            _debug("apkutils fallback failed")
    elif FORCE_ANALYZER == "apkutils" and ApkutilsAPK is None:
        _debug("FORCE_ANALYZER=apkutils set but apkutils2 unavailable")

    # Final attempt: parse AndroidManifest.xml manually if still missing critical fields
    if (
        any(info[k] in (None, "") for k in ["packageName", "versionName"])
        and AXMLPrinter is not None
    ):
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                with zf.open("AndroidManifest.xml") as mf:
                    axml = AXMLPrinter(mf.read())
                    xml_str = axml.get_xml().decode("utf-8", errors="ignore")
                    # Primitive regex fallback (not ideal but better than filename)
                    import re as _re

                    if info["packageName"] in (None, ""):
                        m = _re.search(r'package="([A-Za-z0-9_.]+)"', xml_str)
                        if m:
                            info["packageName"] = m.group(1)
                    if info["versionName"] in (None, ""):
                        m = _re.search(r'versionName="([^"]+)"', xml_str)
                        if m:
                            info["versionName"] = m.group(1)
                    if info["versionCode"] in (None, ""):
                        m = _re.search(r'versionCode="(\d+)"', xml_str)
                        if m:
                            try:
                                info["versionCode"] = int(m.group(1))
                            except Exception:
                                pass
                    _debug(
                        "AXMLPrinter manual parse extracted: pkg=%s vName=%s vCode=%s"
                        % (
                            info["packageName"],
                            info["versionName"],
                            info["versionCode"],
                        )
                    )
        except Exception as e:
            _debug(f"Manual manifest parse failed: {e}")

    # Native code ABIs by direct ZIP scan (universal approach)
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            abis = set()
            for n in zf.namelist():
                if n.startswith("lib/") and n.count("/") >= 2:
                    abi = n.split("/")[1]
                    if abi:
                        abis.add(abi)
            if abis:
                info["nativecode"] = sorted(abis)
    except Exception:
        pass

    # Normalize types
    if isinstance(info["versionCode"], str):
        if info["versionCode"].isdigit():
            info["versionCode"] = int(info["versionCode"])
        else:
            info["versionCode"] = None

    # Deduplicate permissions
    info["permissions"] = sorted(set(info["permissions"]))

    return info


def download_icon_from_url(icon_url: str, package_name: str) -> bool:
    """Download icon from URL and generate density variants in repo/icons-{density}/.

    Returns True if successful.
    """
    if not icon_url or not Image:
        return False

    try:
        resp = requests.get(icon_url, timeout=30)
        resp.raise_for_status()
        img = Image.open(BytesIO(resp.content))
        if img.mode != "RGBA":
            img = img.convert("RGBA")

        # Generate density variants
        for density in ICON_DENSITIES:
            density_dir = REPO_DIR / f"icons-{density}"
            density_dir.mkdir(parents=True, exist_ok=True)
            target = density_dir / f"{package_name}.png"
            # Resize maintaining aspect ratio, target size based on density
            # 640 is roughly xxxhdpi baseline, scale others proportionally
            size = int(density * 192 / 640)  # 192px is a common launcher icon size
            resized = img.copy()
            resized.thumbnail((size, size), Image.Resampling.LANCZOS)
            resized.save(target, format="PNG")
        return True
    except Exception as e:
        print(f"Failed to download icon from {icon_url}: {e}")
        return False


def extract_icon(apk_path: Path, package_name: str) -> Path | None:
    """Extract app icon from APK into repo/icons-{density}/ folders.

    Strategy:
    1. Use androguard get_app_icon() path if available.
    2. Otherwise scan ZIP for common launcher icon names (priority order + density ranking).
    3. If icon is webp and Pillow is available, convert to PNG.
    4. Generate density variants for F-Droid.
    5. Ignore adaptive XML icons for now.
    Returns path if written else None.
    """
    # Check if already extracted (check 640 density as representative)
    check_path = REPO_DIR / "icons-640" / f"{package_name}.png"
    if check_path.exists():
        return check_path
    target_path = ICONS_DIR / f"{package_name}.png"
    if target_path.exists():
        return target_path
    ICONS_DIR.mkdir(exist_ok=True)

    icon_candidate_data: bytes | None = None
    icon_ext: str = "png"
    chosen_name: str | None = None

    # Density ordering high to low
    density_rank = [
        "xxxhdpi",
        "xxhdpi",
        "xhdpi",
        "hdpi",
        "mdpi",
        "ldpi",
    ]

    def density_score(path: str) -> int:
        for i, d in enumerate(density_rank):
            if f"mipmap-{d}" in path or f"drawable-{d}" in path:
                return len(density_rank) - i
        return 0

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            # Attempt androguard specific icon path
            icon_path = None
            if AndroAPK is not None:
                try:
                    a = AndroAPK(apk_path.as_posix())
                    icon_path = a.get_app_icon()
                except Exception:
                    icon_path = None
            entries = zf.namelist()
            launcher_names = {
                "ic_launcher.png",
                "ic_launcher.webp",
                "ic_launcher_round.png",
                "ic_launcher_foreground.png",
            }
            scored: list[tuple[int, str]] = []
            for e in entries:
                el = e.lower()
                if icon_path and e == icon_path and not el.endswith(".xml"):
                    scored.append((density_score(e) + 1000, e))  # force preference
                elif el.split("/")[-1] in launcher_names and not el.endswith(".xml"):
                    scored.append((density_score(e), e))
            # If nothing matched try any mipmap*/ic_launcher* pattern
            if not scored:
                for e in entries:
                    el = e.lower()
                    if (
                        ("ic_launcher" in el or "app_icon" in el)
                        and ("mipmap" in el or "drawable" in el)
                        and not el.endswith(".xml")
                    ):
                        scored.append((density_score(e), e))
            if scored:
                scored.sort(key=lambda x: x[0], reverse=True)
                chosen_name = scored[0][1]
                try:
                    with zf.open(chosen_name) as f:
                        icon_candidate_data = f.read()
                        icon_ext = Path(chosen_name).suffix.lstrip(".").lower() or "png"
                except Exception:
                    icon_candidate_data = None
    except Exception:
        return None

    if not icon_candidate_data:
        return None

    # Convert webp to png if Pillow available
    if icon_ext == "webp" and Image is not None:
        try:
            im = Image.open(BytesIO(icon_candidate_data))
            im.save(target_path, format="PNG")
            return target_path
        except Exception:
            pass

    # Convert to image and generate density variants
    if Image is not None:
        try:
            im = Image.open(BytesIO(icon_candidate_data))
            if im.mode != "RGBA":
                im = im.convert("RGBA")
            # Generate density variants in repo/icons-{density}/
            for density in ICON_DENSITIES:
                density_dir = REPO_DIR / f"icons-{density}"
                density_dir.mkdir(parents=True, exist_ok=True)
                target = density_dir / f"{package_name}.png"
                size = int(density * 192 / 640)
                resized = im.copy()
                resized.thumbnail((size, size), Image.Resampling.LANCZOS)
                resized.save(target, format="PNG")
            return REPO_DIR / "icons-640" / f"{package_name}.png"
        except Exception:
            return None
    return None


def build_index(repo_url: str):
    ts = now_ms()
    apks = list_apks()
    if not apks:
        print("No APKs found in repo/. Nothing to index.")
        return None

    # Build packages map and apps list
    packages = {}
    apps_map = {}
    apps_defs = load_apps_definitions()
    matchers = build_app_matchers(apps_defs)

    for apk_path in apks:
        print(f"Indexing {apk_path.name} ...")
        size = apk_path.stat().st_size
        sha256 = file_sha256(apk_path)
        man = analyze_apk(apk_path)

        pkg = man.get("packageName") or apk_path.stem.replace("-", ".").replace(
            "_", "."
        )
        # Ensure sensible package format (avoid starting with digit, replace invalid chars)
        if pkg and not pkg[0].isalpha():
            pkg = f"x.{pkg}"  # prefix to keep validity
        pkg = pkg.replace("..", ".")
        vname = man.get("versionName") or "1.0"
        vcode = man.get("versionCode") or 1

        pkg_entry = {
            "apkName": apk_path.name,
            "hash": sha256,
            "hashType": "sha256",
            "size": size,
            "added": ts,
            "versionName": str(vname),
            "versionCode": int(vcode)
            if isinstance(vcode, (int, str)) and str(vcode).isdigit()
            else 1,
        }

        if man.get("minSdkVersion"):
            pkg_entry["minSdkVersion"] = str(man["minSdkVersion"]).strip()
        if man.get("targetSdkVersion"):
            pkg_entry["targetSdkVersion"] = str(man["targetSdkVersion"]).strip()
        if man.get("permissions"):
            pkg_entry["uses-permission"] = sorted(set(man["permissions"]))
        if man.get("nativecode"):
            pkg_entry["nativecode"] = man["nativecode"]

        packages.setdefault(pkg, []).append(pkg_entry)

        # app entry (high-level metadata)
        app = apps_map.get(pkg)
        if not app:
            print(f" Creating new app entry for package {pkg}")
            icon_rel = None
            cfg = match_app_config(apk_path.name, pkg, matchers)
            # Try downloading icon from app config URL first
            if cfg and cfg.get("icon"):
                if download_icon_from_url(cfg["icon"], pkg):
                    icon_rel = (
                        f"{pkg}.png"  # F-Droid client will look in icons-{density}/
                    )
            # Fall back to extracting from APK
            if not icon_rel:
                extracted = extract_icon(apk_path, pkg)
                if extracted and extracted.exists():
                    icon_rel = f"{pkg}.png"
            if cfg:
                # Use apps.json definitions to override label and metadata
                raw_desc = cfg.get(
                    "description", "This app is mirrored from its upstream releases."
                )
                summary = raw_desc[:77] + "..." if len(raw_desc) > 80 else raw_desc
                apps_map[pkg] = {
                    "packageName": pkg,
                    "name": cfg.get("name") or man.get("label") or pkg,
                    "summary": summary,
                    "description": raw_desc,
                    "license": cfg.get("license", "Unknown"),
                    "categories": cfg.get("categories", ["System"]),
                    "added": ts,
                    "lastUpdated": ts,
                    **({"icon": icon_rel} if icon_rel else {}),
                }
            else:
                # Fallback generic entry
                apps_map[pkg] = {
                    "packageName": pkg,
                    "name": man.get("label") or pkg,
                    "summary": "App from GitHub release",
                    "description": "This app is mirrored from its upstream releases.",
                    "license": "Unknown",
                    "categories": ["System"],
                    "added": ts,
                    "lastUpdated": ts,
                    **({"icon": icon_rel} if icon_rel else {}),
                }
        else:
            # update lastUpdated
            app["lastUpdated"] = max(app.get("lastUpdated", ts), ts)

    # finalize suggestedVersionCode
    for pkg, vers in packages.items():
        try:
            svc = max(int(v.get("versionCode", 0)) for v in vers)
        except Exception:
            svc = 0
        if pkg in apps_map:
            apps_map[pkg]["suggestedVersionCode"] = svc

    repo_meta = {
        "timestamp": ts,
        "version": 20002,
        "name": "F-Droid Forwarder Repository",
        "icon": "icon.png" if (ROOT / "icon.png").exists() else None,
        "address": repo_url,
        "webBaseUrl": repo_url,
        "description": "This is a manually generated repository index without fdroidserver.",
        "mirrors": [repo_url],
    }
    # prune None values
    repo_meta = {k: v for k, v in repo_meta.items() if v is not None}

    index = {
        "repo": repo_meta,
        "requests": {"install": [], "uninstall": []},
        "apps": sorted(apps_map.values(), key=lambda x: x["packageName"]),
        "packages": {
            k: sorted(v, key=lambda x: int(x.get("versionCode", 0)), reverse=True)
            for k, v in packages.items()
        },
    }

    out_json = REPO_DIR / "index-v1.json"
    REPO_DIR.mkdir(exist_ok=True)
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(index, f, ensure_ascii=False, separators=(",", ":"))
    print(f"Wrote {out_json}")

    return out_json


def pack_jar(index_json: Path) -> Path:
    jar_path = index_json.with_suffix(".jar")
    # Create a simple JAR (ZIP) with the JSON at root
    with zipfile.ZipFile(jar_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(index_json, arcname="index-v1.json")
    print(f"Packed {jar_path}")
    return jar_path


def jarsigner_available() -> bool:
    try:
        subprocess.run(
            ["jarsigner", "-version"],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        return True
    except Exception:
        return False


def sign_jar(jar_path: Path):
    if not jarsigner_available():
        print("jarsigner not available. Skipping signing.")
        return False

    keystore = os.environ.get("KEYSTORE", (ROOT / "keystore.p12").as_posix())
    storepass = os.environ.get(
        "STOREPASS", os.environ.get("KEYSTORE_PASSWORD", "fdroid")
    )
    keypass = os.environ.get("KEYPASS", os.environ.get("KEY_PASSWORD", "fdroid"))
    alias = os.environ.get("KEYALIAS", "fdroid")

    if not Path(keystore).exists():
        print(f"Keystore not found at {keystore}. Skipping signing.")
        return False

    print(f"Signing {jar_path.name} with alias '{alias}' ...")
    try:
        # jarsigner autodetects PKCS12 by extension
        cmd = [
            "jarsigner",
            "-keystore",
            keystore,
            "-storepass",
            storepass,
            "-keypass",
            keypass,
            jar_path.as_posix(),
            alias,
        ]
        res = subprocess.run(cmd, check=False)
        if res.returncode != 0:
            print("jarsigner failed. Jar will remain unsigned.")
            return False
        print("Jar signed successfully.")

        # Extract SHA256 certificate fingerprint for client verification
        try:
            fp_cmd = [
                "keytool",
                "-list",
                "-keystore",
                keystore,
                "-storepass",
                storepass,
                "-alias",
                alias,
                "-v",
            ]
            out = subprocess.run(
                fp_cmd,
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            if out.returncode == 0:
                sha256 = None
                for line in out.stdout.splitlines():
                    if "SHA256:" in line:
                        sha256 = line.split("SHA256:", 1)[1].strip().replace(" ", "")
                        break
                if sha256:
                    print(f"Certificate SHA256 fingerprint: {sha256}")
                    print(
                        "Provide this fingerprint to users if the client requests verification."
                    )
                else:
                    print("Could not parse SHA256 fingerprint from keystore output.")
            else:
                print("keytool listing failed; fingerprint unavailable.")
        except Exception as e:
            print(f"Fingerprint extraction failed: {e}")
        return True
    except Exception as e:
        print(f"Signing error: {e}")
        return False


def main():
    repo_cfg = load_repo_config()
    repo_url = os.environ.get("REPO_URL") or repo_cfg.get("url") or ""

    index_json = build_index(repo_url)
    if not index_json:
        return 1

    jar = pack_jar(index_json)
    if os.environ.get("SIGN_INDEX") == "1":
        sign_jar(jar)
    else:
        print("Signing disabled. Set SIGN_INDEX=1 and provide keystore to sign.")

    return 0


if __name__ == "__main__":
    sys.exit(main())

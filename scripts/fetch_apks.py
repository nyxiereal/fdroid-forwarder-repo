#!/usr/bin/env python3
"""
F-Droid Forwarder - APK Fetcher
Downloads the latest APKs from GitHub releases for configured apps.
"""

import json
import os
import sys
import re
import requests
from pathlib import Path
import hashlib

# Configuration
APPS_JSON = "apps.json"
REPO_DIR = "repo"
METADATA_DIR = "metadata"
ICONS_DIR = "icons"
TEMP_DIR = "temp"
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")

def load_apps_config():
    """Load apps configuration from JSON file."""
    with open(APPS_JSON, 'r') as f:
        return json.load(f)

def get_github_headers():
    """Get headers for GitHub API requests."""
    headers = {
        "Accept": "application/vnd.github.v3+json",
        "User-Agent": "F-Droid-Forwarder"
    }
    if GITHUB_TOKEN:
        headers["Authorization"] = f"token {GITHUB_TOKEN}"
    return headers

def get_latest_release(repo):
    """Get the latest release info from a GitHub repository."""
    url = f"https://api.github.com/repos/{repo}/releases/latest"
    print(f"Fetching latest release for {repo}...")
    
    response = requests.get(url, headers=get_github_headers())
    
    if response.status_code == 404:
        # Try to get releases list if latest doesn't exist
        url = f"https://api.github.com/repos/{repo}/releases"
        response = requests.get(url, headers=get_github_headers())
        if response.status_code == 200 and response.json():
            return response.json()[0]
    
    if response.status_code == 200:
        return response.json()
    else:
        print(f"Warning: Could not fetch release for {repo}: {response.status_code}")
        return None

def find_apk_asset(app, assets):
    """Find the best APK asset from release assets with per-app filtering rules.

    Custom rules requested:
    - KernelSU-Next: exclude assets containing 'spoofed'
    - gamehub-lite: exclude assets containing any of ['antutu','ludashi','pubg']
    - AzaharPlus: require assets containing '_replaces_azahar'
    - InstallerX-Revived: require assets containing 'offline'
    """
    repo = app.get('repo','').lower()
    name_rules_required = None  # substring required
    name_rules_exclude = []     # substrings excluded

    if repo == 'kernelsu-next/kernelsu-next':
        name_rules_exclude.append('spoofed')
    elif repo == 'producdevity/gamehub-lite':
        name_rules_exclude.extend(['antutu','ludashi','pubg'])
    elif repo == 'azaharplus/azaharplus':
        name_rules_required = '_replaces_azahar'
    elif repo == 'wxxsfxyzm/installerx-revived':
        name_rules_required = 'offline'

    def asset_matches(name: str) -> bool:
        if not name.endswith('.apk'):
            return False
        if any(x in name for x in name_rules_exclude):
            return False
        if name_rules_required and name_rules_required not in name:
            return False
        return True

    apk_assets = []
    for asset in assets:
        name = asset['name'].lower()
        if asset_matches(name):
            # Base priority heuristics
            priority = 0
            if 'universal' in name or 'release' in name:
                priority += 10
            if 'arm64' in name or 'arm64-v8a' in name:
                priority += 5
            if 'debug' in name:
                priority -= 100
            if 'unsigned' in name:
                priority -= 50
            # Reward required rule match slightly (already filtered, but for tie-breaking)
            if name_rules_required and name_rules_required in name:
                priority += 3
            apk_assets.append({'asset': asset, 'priority': priority})

    # Fallback: if required rule produced no matches, try again without requirement
    if name_rules_required and not apk_assets:
        print(f"No assets matched required substring '{name_rules_required}' for {app['name']}. Falling back to generic selection.")
        name_rules_required = None
        for asset in assets:
            name = asset['name'].lower()
            if not name.endswith('.apk'):
                continue
            if any(x in name for x in name_rules_exclude):
                continue
            priority = 0
            if 'universal' in name or 'release' in name:
                priority += 10
            if 'arm64' in name or 'arm64-v8a' in name:
                priority += 5
            if 'debug' in name:
                priority -= 100
            if 'unsigned' in name:
                priority -= 50
            apk_assets.append({'asset': asset, 'priority': priority})

    if not apk_assets:
        return None
    apk_assets.sort(key=lambda x: x['priority'], reverse=True)
    chosen = apk_assets[0]['asset']
    print(f"Selected APK asset: {chosen['name']}")
    return chosen

def download_file(url, dest_path):
    """Download a file from URL to destination path."""
    print(f"Downloading {url}...")
    response = requests.get(url, headers=get_github_headers(), stream=True)
    response.raise_for_status()
    
    with open(dest_path, 'wb') as f:
        for chunk in response.iter_content(chunk_size=8192):
            f.write(chunk)
    
    print(f"Downloaded to {dest_path}")
    return dest_path

def calculate_sha256(file_path):
    """Calculate SHA256 hash of a file."""
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def sanitize_package_name(name):
    """Create a safe package name from app name."""
    # Remove special characters and convert to lowercase
    safe_name = re.sub(r'[^a-zA-Z0-9]+', '.', name.lower())
    safe_name = safe_name.strip('.')
    return f"com.github.{safe_name}"

def download_icon(icon_url, package_name):
    """Download app icon."""
    if not icon_url:
        return None
    
    try:
        icon_path = os.path.join(ICONS_DIR, f"{package_name}.png")
        download_file(icon_url, icon_path)
        return icon_path
    except Exception as e:
        print(f"Warning: Could not download icon: {e}")
        return None

def create_metadata_file(app, package_name, apk_info):
    """Create F-Droid metadata file for an app, including a prebuilt build entry."""
    metadata_path = os.path.join(METADATA_DIR, f"{package_name}.yml")

    repo_url = f"https://github.com/{app['repo']}"
    version = apk_info.get('version', 'Unknown')
    version_code = apk_info.get('version_code', '1')
    tag = apk_info.get('tag', version)  # original tag name if available
    apk_filename = apk_info.get('filename')

    # Ensure summary is trimmed cleanly
    raw_summary = app['description']
    summary = raw_summary[:77] + '...' if len(raw_summary) > 80 else raw_summary

    metadata = (
        f"Categories:\n"
        f"  - {app.get('categories', ['System'])[0]}\n"
        f"License: {app.get('license', 'Unknown')}\n"
        f"WebSite: {repo_url}\n"
        f"SourceCode: {repo_url}\n"
        f"IssueTracker: {repo_url}/issues\n"
        f"Changelog: {repo_url}/releases\n\n"
        f"AutoName: {app['name']}\n"
        f"Summary: {summary}\n"
        f"Description: |-\n"
        f"    {app['description']}\n\n"
        f"    This app is automatically mirrored from the GitHub repository.\n"
        f"    Visit the source code link for more information.\n\n"
        f"RepoType: git\n"
        f"Repo: {repo_url}\n\n"
        f"Builds:\n"
        f"  - versionName: {version}\n"
        f"    versionCode: {version_code}\n"
        f"    commit: {tag}\n"
        f"    subdir: .\n"
        f"    output: {apk_filename}\n"
        f"AutoUpdateMode: None\n"
        f"UpdateCheckMode: None\n"
        f"CurrentVersion: {version}\n"
        f"CurrentVersionCode: {version_code}\n"
    )

    with open(metadata_path, 'w') as f:
        f.write(metadata)

    print(f"Created metadata: {metadata_path}")

def process_app(app):
    """Process a single app: fetch release, download APK, create metadata."""
    print(f"\n{'='*60}")
    print(f"Processing: {app['name']}")
    print(f"{'='*60}")
    
    release = get_latest_release(app['repo'])
    if not release:
        print(f"Skipping {app['name']}: No release found")
        return False

    # Determine latest release version
    latest_version_raw = release.get('tag_name') or release.get('name') or ''
    latest_version = (latest_version_raw or '1.0.0').lstrip('v')

    # Generate package name early for metadata checks
    package_name = sanitize_package_name(app['name'])
    metadata_path = os.path.join(METADATA_DIR, f"{package_name}.yml")

    def read_existing_version(path: str) -> str | None:
        if not os.path.exists(path):
            return None
        try:
            with open(path, 'r', encoding='utf-8') as mf:
                for line in mf:
                    # Prioritize CurrentVersion, else first versionName occurrence
                    if line.startswith('CurrentVersion:'):
                        return line.split(':', 1)[1].strip().lstrip('v')
                    if line.strip().startswith('versionName:'):
                        parts = line.split(':', 1)
                        if len(parts) == 2 and parts[1].strip():
                            return parts[1].strip().lstrip('v')
        except Exception as e:
            print(f"Warning: Could not read existing metadata for version check: {e}")
        return None

    existing_version = read_existing_version(metadata_path)
    force_update = os.environ.get('FORCE_UPDATE') == '1'
    if existing_version and existing_version == latest_version and not force_update:
        print(f"Up-to-date: {app['name']} (version {existing_version}) – skipping download")
        return True  # treat as success
    
    # Find APK in release assets
    apk_asset = find_apk_asset(app, release.get('assets', []))
    if not apk_asset:
        print(f"Skipping {app['name']}: No APK found in release")
        return False
    
    # package_name already computed above
    
    # Download APK
    apk_filename = apk_asset['name']
    apk_path = os.path.join(REPO_DIR, apk_filename)
    
    try:
        download_file(apk_asset['browser_download_url'], apk_path)
        
        # Calculate checksum
        sha256 = calculate_sha256(apk_path)
        print(f"SHA256: {sha256}")
        
        # Extract version info from tag or filename
        version = release.get('tag_name', '1.0.0').lstrip('v')
        version_code = re.sub(r'[^0-9]', '', version) or '1'
        
        apk_info = {
            'version': version,
            'version_code': version_code,
            'filename': apk_filename,
            'sha256': sha256,
            'tag': release.get('tag_name', version)
        }
        
        # Download icon
        download_icon(app.get('icon'), package_name)
        
        # Create metadata
        create_metadata_file(app, package_name, apk_info)
        
        print(f"✓ Successfully processed {app['name']}")
        return True
        
    except Exception as e:
        print(f"✗ Error processing {app['name']}: {e}")
        return False

def main():
    """Main entry point."""
    print("F-Droid Forwarder - APK Fetcher")
    print("=" * 60)
    
    # Create directories
    for directory in [REPO_DIR, METADATA_DIR, ICONS_DIR, TEMP_DIR]:
        Path(directory).mkdir(exist_ok=True)
    
    # Load apps configuration
    config = load_apps_config()
    apps = config.get('apps', [])
    
    print(f"\nFound {len(apps)} apps to process")
    
    # Process each app
    success_count = 0
    for app in apps:
        if process_app(app):
            success_count += 1
    
    print(f"\n{'='*60}")
    print(f"Processing complete: {success_count}/{len(apps)} apps successful")
    print(f"{'='*60}")
    
    return 0 if success_count > 0 else 1

if __name__ == "__main__":
    sys.exit(main())

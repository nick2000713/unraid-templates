#!/usr/bin/env python3
"""Checks the templates against https://ca.unraid.net/submit/help."""
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
CATEGORIES = set("""AI: Backup: Cloud: Crypto: Downloaders: Drivers: GameServers: HomeAutomation: MediaApp: MediaApp:Books
MediaApp:Music MediaApp:Photos MediaApp:Video MediaApp:Other MediaServer: MediaServer:Books MediaServer:Music
MediaServer:Photos MediaServer:Video MediaServer:Other Network: Network:DNS Network:FTP Network:Management
Network:Messenger Network:Proxy Network:Voip Network:VPN Network:Privacy Network:Web Network:Other Productivity:
Security: Tools: Tools:System Tools:Utilities Other:""".split())
ATTRIBUTES = {"Name", "Target", "Default", "Mode", "Description", "Type", "Display", "Required", "Mask"}
IMAGE_HOSTS = {"raw.githubusercontent.com", "github.com", "gitlab.com", "cdn.jsdelivr.net"}
problems = []


def text(root, tag):
    return (root.findtext(tag) or "").strip()


def check_images(name, root):
    for tag in ("Icon", "Screenshot", "Photo"):
        for image in root.findall(tag):
            url = urlparse((image.text or "").strip())
            if url.scheme != "https" or url.hostname not in IMAGE_HOSTS:
                problems.append(f"{name}: {tag} is not on an approved image host")


def check_template(path):
    root, name = ET.parse(path).getroot(), path.name
    if root.tag != "Container" or root.get("version") != "2":
        problems.append(f'{name}: the root must be <Container version="2">')
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", text(root, "Name")):
        problems.append(f"{name}: invalid container name")
    for tag in ("Repository", "Overview", "Support", "Project", "Category", "Icon"):
        if not text(root, tag):
            problems.append(f"{name}: {tag} is missing")
    for category in text(root, "Category").split():
        if category not in CATEGORIES:
            problems.append(f"{name}: unknown category {category}")
    check_images(name, root)
    seen, ports = set(), set()
    for config in root.findall("Config"):
        label = config.get("Name")
        if set(config.attrib) != ATTRIBUTES:
            problems.append(f"{name}: {label} needs exactly the nine attributes")
        if (config.text or "").strip():
            problems.append(f"{name}: {label} contains a saved value")
        key = (config.get("Type"), config.get("Target"))
        if key in seen:
            problems.append(f"{name}: {label} is there twice")
        seen.add(key)
        if config.get("Type") == "Port":
            ports.add(config.get("Target"))
        secret = re.search(r"KEY|TOKEN|SECRET|PASSWORD|DATABASE_URL", config.get("Target") or "")
        if secret and (config.get("Mask") != "true" or config.get("Default")):
            problems.append(f"{name}: {label} must be hidden and empty")
    for port in re.findall(r"\[PORT:(\d+)\]", text(root, "WebUI")):
        if port not in ports:
            problems.append(f"{name}: WebUI uses a port without a setting")


templates = sorted((ROOT / "templates").glob("*.xml"))
if not templates:
    problems.append("no templates found")
for template in templates:
    check_template(template)
profile = ET.parse(ROOT / "ca_profile.xml").getroot()
if not text(profile, "Profile"):
    problems.append("ca_profile.xml: Profile is empty")
check_images("ca_profile.xml", profile)
if problems:
    sys.exit("\n".join(problems))
print(f"{len(templates)} template(s) checked, no problems found")

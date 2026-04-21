# AI Trojan File Analyzer

## Overview
This project detects executable files and analyzes them using threat intelligence.

## My Role (Manuel)
- Built Input Automation Agent
- Integrated Threat Intelligence using VirusTotal API

## Features
- Monitors uploads folder
- Filters executable files (.exe, .dll)
- Moves files to processing folder
- Checks malware using VirusTotal

## How to Run
1. Install dependencies:
   pip install -r requirements.txt

2. Add your VirusTotal API key in threat_intel.py

3. Run:
   python3 watcher.py

4. Drop files into uploads folder

## Output
Displays whether file is malicious or safe

# Task 3: Secure Coding Review

**Intern:** Ghulam Mustafa  
**Organization:** CodeAlpha  
**Project:** Network Security Monitoring Dashboard  
**Language:** Python

## Objective
To review Python source code, identify potential security issues, apply secure coding improvements, and verify the updated code.

## Tools Used
- Python
- Bandit 1.9.4
- Visual Studio Code
- Scapy

## Security Issues Identified
The original code scan identified five Low-severity B110 findings related to silent exception handling.

## Security Improvements
1. Replaced silent exception handling with logging.
2. Added a maximum tracked-source limit of 2000.
3. Improved memory management for source tracking.
4. Preserved bounded packet queue and packet history.

## Security Scan Results

| Metric | Original Code | Secure Code |
|---|---:|---:|
| Lines scanned | 2417 | 394 |
| Low findings | 5 | 0 |
| Medium findings | 0 | 0 |
| High findings | 0 | 0 |

Note: Different code scopes were scanned, so these results are not a direct like-for-like comparison.

## Runtime Testing
- Dashboard launch: Passed
- Start/Stop capture: Passed
- Packet capture: Passed
- CSV export: Passed
- Application shutdown: Passed

## Conclusion
The reviewed secure version passed the Bandit scan without reported issues and successfully completed the documented runtime tests.

A clean static-analysis result does not guarantee that an application is completely free of security vulnerabilities.
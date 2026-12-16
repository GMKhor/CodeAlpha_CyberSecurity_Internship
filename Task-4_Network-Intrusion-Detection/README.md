
# Task 4: Network Intrusion Detection System

## Project Overview
This project demonstrates a basic network-based Intrusion Detection System (IDS) using Suricata 8.0.8 on Windows 10. Suricata monitored live Wi-Fi traffic and generated alerts using a custom ICMP detection rule.

## Objectives
- Configure Suricata as a network IDS.
- Monitor live network traffic.
- Create and load a custom detection rule.
- Generate and review test alerts.
- Record monitoring statistics.
- Document an alert review and response procedure.

## Tools Used
- Suricata 8.0.8
- Npcap
- Windows 10
- PowerShell

## Custom Detection Rule
```text
alert icmp any any -> any any (msg:"CodeAlpha ICMP Test Alert"; sid:1000001; rev:1;)
```

This broad ICMP rule was created for functional testing. It can alert on normal ICMP and IPv6 control traffic. An alert does not automatically mean an attack has occurred.

## Implementation Steps
1. Installed Suricata and verified Npcap support.
2. Configured Suricata to load the custom `local.rules` file.
3. Tested the configuration successfully.
4. Started live traffic monitoring on the Wi-Fi adapter in IDS mode.
5. Generated benign test ICMP traffic using ping.
6. Reviewed `fast.log` and `eve.json`.
7. Stopped Suricata cleanly and recorded the final statistics.

## Test Results
- Suricata version: 8.0.8
- Rules loaded: 1
- Rules failed: 0
- Packets captured: 8,729
- Packets dropped: 0 (0.00%)
- Alerts generated: 47
- Flows processed: 495
- Monitoring duration: approximately 28 minutes 45 seconds

See the `reports` folder for the test alert sample and monitoring report.

## Alert Review and Response Procedure
1. Review the alert timestamp, signature ID, protocol, and network details in the secured logs.
2. Determine whether the detected traffic is expected or unusual.
3. Correlate the alert with other network and endpoint logs.
4. If suspicious activity is confirmed, notify the responsible administrator and follow the incident-response procedure.
5. Preserve relevant evidence and document the investigation.
6. Do not block traffic solely because this broad ICMP test rule generated an alert.

## Limitations
- Only one custom ICMP rule was loaded.
- An Emerging Threats or other external ruleset was not configured.
- Monitoring was performed in IDS mode; automatic blocking was not implemented.
- The 47 alerts were test rule matches, not 47 confirmed attacks.
- Alerts included benign ICMP and IPv6 control traffic.

## Project Structure
```text
Task-4_Network-Intrusion-Detection/
├── rules/
│   └── local.rules
├── reports/
│   ├── fast-log-sample.txt
│   └── monitoring-results.txt
├── screenshots/
└── README.md
```

## Conclusion
Suricata was successfully configured to monitor live Wi-Fi traffic and load a custom ICMP test rule. The capture completed with zero packet drops and generated test alerts. This project demonstrates basic IDS configuration, live traffic monitoring, rule testing, alert review, and documentation. It is a proof-of-concept setup, not a complete production threat-detection deployment.

## Author
Ghulam Mustafa

CodeAlpha Cyber Security Internship

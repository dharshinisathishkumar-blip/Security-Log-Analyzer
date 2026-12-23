
from collections import Counter
import csv

LOG_FILE = "sample_logs.txt"
ALERT_FILE = "alerts.txt"


def analyze_logs():

    failed_attempts = Counter()
    ip_timestamps = {}

    total_logs = 0
    successful_logins = 0

    # Read security log file
    with open(LOG_FILE, "r") as file:

        for line in file:

            total_logs += 1

            if "FAILED_LOGIN" in line:

                ip = line.split("from")[-1].strip()
                failed_attempts[ip] += 1

                timestamp = line[:19]

                if ip not in ip_timestamps:
                    ip_timestamps[ip] = []

                ip_timestamps[ip].append(timestamp)

            elif "logged in successfully" in line:
                successful_logins += 1

    # Generate security alerts
    alerts = []

    for ip, count in failed_attempts.items():

        if count >= 5:
            severity = "HIGH"
            message = "Possible brute-force activity"

        elif count >= 3:
            severity = "MEDIUM"
            message = "Repeated failed login attempts"

        else:
            severity = "LOW"
            message = "Few failed login attempts"

        alerts.append(
            f"IP: {ip} | Attempts: {count} | "
            f"Severity: {severity} | Alert: {message}"
        )

    # Save alerts in TXT file
    with open(ALERT_FILE, "w") as file:

        for alert in alerts:
            file.write(alert + "\n")

    # Generate CSV security report
    with open("security_report.csv", "w", newline="") as file:

        writer = csv.writer(file)

        writer.writerow([
            "IP Address",
            "Failed Attempts",
            "Severity",
            "Alert",
            "First Failed Attempt",
            "Last Failed Attempt"
        ])

        for ip, count in failed_attempts.items():

            if count >= 5:
                severity = "HIGH"
                message = "Possible brute-force activity"

            elif count >= 3:
                severity = "MEDIUM"
                message = "Repeated failed login attempts"

            else:
                severity = "LOW"
                message = "Few failed login attempts"

            writer.writerow([
                ip,
                count,
                severity,
                message,
                ip_timestamps[ip][0],
                ip_timestamps[ip][-1]
            ])

    # Display results
    print("\n===== SECURITY LOG ANALYZER =====")

    print("Total log entries:", total_logs)
    print("Successful logins:", successful_logins)
    print("Suspicious IP addresses:", len(failed_attempts))

    print("\n===== SECURITY ALERTS =====")

    if alerts:
        for alert in alerts:
            print(alert)
    else:
        print("No suspicious activity detected.")

    print("\nAlerts saved successfully in alerts.txt")
    print("CSV report saved successfully in security_report.csv")


if __name__ == "__main__":
    analyze_logs()

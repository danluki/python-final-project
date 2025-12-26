import json
import requests
import pandas as pd
import matplotlib.pyplot as plt

import os
from dotenv import load_dotenv

# Загружаем переменные окружения из .env файла
load_dotenv()

# Получаем API ключ для Vulners из окружения
VULNERS_API_KEY = os.getenv("VULNERS_API_KEY")

if not VULNERS_API_KEY:
    raise RuntimeError("VULNERS_API_KEY is not set in environment")

# Порог CVSS для классификации высокоопасных уязвимостей
CVSS_THRESHOLD = 7.0

def load_suricata_logs(path):
    """
    Загрузка логов событий сетевой безопасности Suricata в формате JSON.
    """
    with open(path, "r") as f:
        return json.load(f)

def get_vulnerabilities(query="Fortinet AND RCE order:published", size=10):
    """
    Получение списка уязвимостей с Vulners API.
    Используется POST-запрос с авторизацией через X-Api-Key.
    Параметры:
        query - поисковый запрос (например, конкретный софт или тип уязвимости)
        size - количество результатов для выборки
    Возвращает: список уязвимостей в формате JSON.
    """
    url = "https://vulners.com/api/v3/search/lucene/"
    resp = requests.post(
        url,
        headers={
        "X-Api-Key": VULNERS_API_KEY,
        "Content-Type": "application/json"
        },
        json={"query": "Fortinet AND RCE order:published", "size": size},
    )
    return resp.json()["data"]["search"]


def analyze_dns_logs(logs):
    """
    Анализ логов Suricata для выявления подозрительных IP.
    Логи преобразуются в DataFrame, подсчитывается количество событий на IP.
    IP с количеством событий >1 считаются подозрительными.
    """
    df = pd.DataFrame(logs)
    df['severity'] = df['alert'].apply(lambda x: x['severity'])
    ip_counts = df.groupby('src_ip').size().reset_index(name='count')
    suspicious_ips = ip_counts[ip_counts['count'] > 1]

    return suspicious_ips


def analyze_vulnerabilities(vulns):
    """
    Фильтрация уязвимостей с высоким CVSS.
    Возвращает DataFrame с ID уязвимости и CVSS score >= CVSS_THRESHOLD.
    """
    results = []
    for v in vulns:
        cvss = v["_source"].get("cvss", {}).get("score", 0)
        if cvss >= CVSS_THRESHOLD:
            results.append({
                "id": v["_source"]["id"],
                "cvss": cvss
            })
    return pd.DataFrame(results)


def respond_to_threats(suspicious_ips):
    """
    Имитированная реакция на угрозы.
    Для каждого подозрительного IP выводится сообщение о предупреждении и блокировке.
    """
    for ip in suspicious_ips["src_ip"]:
        print(f"[ALERT] Suspicious activity detected from IP {ip}")
        print(f"[ACTION] Blocking IP {ip} (simulation)")


def save_report(df, path):
    df.to_csv(path, index=False)

def build_chart(df):
    """
    Строит график подозрительных IP по количеству событий.
    """
    plt.figure()
    plt.bar(df["src_ip"], df["count"])
    plt.title("Top Suspicious IPs")
    plt.xlabel("IP Address")
    plt.ylabel("DNS Requests")
    plt.savefig("reports/threats_chart.png")
    plt.close()

def save_vuln_report_and_chart(vulns_df, report_path="reports/report_vulns.csv", chart_path="reports/vulns_chart.png"):
    """
    Сохраняет отчет по уязвимостям и строит график CVSS score.
    """
    if vulns_df.empty:
        print("[INFO] No high CVSS vulnerabilities found.")
        return

    print(f"[INFO] Found {len(vulns_df)} high CVSS vulnerabilities")
    
    vulns_df.to_csv(report_path, index=False)

    plt.figure()
    plt.bar(vulns_df["id"], vulns_df["cvss"])
    plt.title("High CVSS Vulnerabilities")
    plt.xlabel("Vulnerability ID")
    plt.ylabel("CVSS Score")
    plt.xticks(rotation=45, fontsize=8)
    plt.tight_layout()
    plt.savefig(chart_path)
    plt.close()

def main():
    logs = load_suricata_logs("logs/sample.json")
    suspicious_ips = analyze_dns_logs(logs)

    if not suspicious_ips.empty:
        respond_to_threats(suspicious_ips)

    save_report(suspicious_ips, "reports/report.csv")
    build_chart(suspicious_ips)

    vulns = get_vulnerabilities()
    vulns_df = analyze_vulnerabilities(vulns)

    save_vuln_report_and_chart(vulns_df)

    print("Report and chart saved successfully.")

if __name__ == "__main__":
    main()
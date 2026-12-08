
import requests
import pandas as pd
import argparse
import time
import os

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font
from openpyxl.utils.dataframe import dataframe_to_rows


API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

RESULTS_PER_PAGE = 2000

# Если есть API Key от NVD, можно указать его
API_KEY = os.getenv("NVD_API_KEY")

HEADERS = {}
if API_KEY:
    HEADERS["apiKey"] = API_KEY


def get_cves(params):
    """Получение всех страниц результатов NVD."""

    results = []
    start_index = 0

    while True:
        request_params = params.copy()
        request_params["resultsPerPage"] = RESULTS_PER_PAGE
        request_params["startIndex"] = start_index

        response = requests.get(
            API_URL,
            params=request_params,
            headers=HEADERS,
            timeout=60
        )

        response.raise_for_status()
        data = response.json()

        vulnerabilities = data.get("vulnerabilities", [])
        results.extend(vulnerabilities)

        total_results = data.get("totalResults", 0)

        print(
            f"Получено {len(results)} из {total_results}"
        )

        if not vulnerabilities:
            break

        start_index += len(vulnerabilities)

        if start_index >= total_results:
            break

        # Ограничение частоты запросов
        if not API_KEY:
            time.sleep(6)

    return results


def extract_models(configurations):
    """Извлечение моделей и версий из CPE."""

    models = set()

    def process_nodes(nodes):
        for node in nodes:
            for match in node.get("cpeMatch", []):

                criteria = match.get("criteria", "")

                if criteria.startswith("cpe:2.3:"):
                    parts = criteria.split(":")

                    if len(parts) >= 6:
                        vendor = parts[3]
                        product = parts[4]
                        version = parts[5]

                        model = f"{vendor}:{product}:{version}"
                        models.add(model)

            # Обработка вложенных узлов
            process_nodes(node.get("children", []))

    for config in configurations:
        process_nodes(config.get("nodes", []))

    return "\n".join(sorted(models)) if models else "Не указано"


def extract_cvss(metrics):
    """Получение CVSS, версии и критичности."""

    versions = [
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0")
    ]

    for metric_key, version in versions:

        metric_list = metrics.get(metric_key, [])

        if not metric_list:
            continue

        # Предпочитаем оценку NVD Primary
        metric = next(
            (
                item for item in metric_list
                if item.get("type") == "Primary"
            ),
            metric_list[0]
        )

        cvss_data = metric.get("cvssData", {})

        score = cvss_data.get("baseScore")

        severity = (
            cvss_data.get("baseSeverity")
            or metric.get("baseSeverity")
            or "Не указано"
        )

        vector = cvss_data.get("vectorString", "Не указано")

        return (
            severity,
            f"{score} (CVSS {version})" if score is not None
            else f"Нет данных (CVSS {version})",
            vector
        )

    return "Не указано", "Нет данных", "Не указано"


def extract_description(cve):
    """Получение английского описания."""

    for desc in cve.get("descriptions", []):
        if desc.get("lang") == "en":
            return desc.get("value", "")

    return "Описание отсутствует"


def extract_links(cve):
    """Получение ссылок на уязвимость."""

    links = [
        f"https://nvd.nist.gov/vuln/detail/{cve.get('id')}"
    ]

    for reference in cve.get("references", []):
        url = reference.get("url")

        if url and url not in links:
            links.append(url)

    return "\n".join(links)


def process_cve(item):
    """Формирование строки отчета."""

    cve = item.get("cve", {})

    severity, cvss, vector = extract_cvss(
        cve.get("metrics", {})
    )

    return {
        "Models": extract_models(
            cve.get("configurations", [])
        ),
        "Критичность": severity,
        "CVSS": cvss,
        "CVSS Vector": vector,
        "CVE": cve.get("id", ""),
        "Описание": extract_description(cve),
        "Ссылки": extract_links(cve)
    }


def save_excel(results, filename):
    """Сохранение результатов в Excel."""

    columns = [
        "Models",
        "Критичность",
        "CVSS",
        "CVSS Vector",
        "CVE",
        "Описание",
        "Ссылки"
    ]

    df = pd.DataFrame(results, columns=columns)

    if not df.empty:
        df.drop_duplicates(subset=["CVE"], inplace=True)

    wb = Workbook()
    ws = wb.active
    ws.title = "CVE Report"

    for row_index, row in enumerate(
        dataframe_to_rows(df, index=False, header=True), 1
    ):
        for col_index, value in enumerate(row, 1):

            cell = ws.cell(
                row=row_index,
                column=col_index,
                value=value
            )

            cell.alignment = Alignment(
                vertical="top",
                wrap_text=True
            )

            if row_index == 1:
                cell.font = Font(bold=True)

            # Ссылка на страницу CVE
            if row_index > 1 and col_index == 5 and value:
                cell.hyperlink = (
                    f"https://nvd.nist.gov/vuln/detail/{value}"
                )
                cell.style = "Hyperlink"

    # Ширина столбцов
    widths = {
        "A": 40,
        "B": 18,
        "C": 20,
        "D": 45,
        "E": 20,
        "F": 80,
        "G": 80
    }

    for column, width in widths.items():
        ws.column_dimensions[column].width = width

    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions

    wb.save(filename)

    print(f"\nФайл сохранен: {filename}")
    print(f"Количество CVE: {len(df)}")


def main():

    parser = argparse.ArgumentParser(
        description="NVD CVE Parser"
    )

    group = parser.add_mutually_exclusive_group(required=True)

    group.add_argument(
        "--cpe",
        help="Поиск по конкретному CPE"
    )

    group.add_argument(
        "--keywords",
        help="Поиск по ключевым словам через запятую"
    )

    args = parser.parse_args()

    all_results = []

    if args.cpe:

        print(f"Поиск по CPE: {args.cpe}")

        params = {
            "cpeName": args.cpe
        }

        vulnerabilities = get_cves(params)

        for item in vulnerabilities:
            all_results.append(process_cve(item))

        filename = "CPE_CVE_Report.xlsx"

    elif args.keywords:

        keywords = [
            kw.strip()
            for kw in args.keywords.split(",")
            if kw.strip()
        ]

        for keyword in keywords:

            print(f"\nПоиск по ключевому слову: {keyword}")

            params = {
                "keywordSearch": keyword
            }

            vulnerabilities = get_cves(params)

            for item in vulnerabilities:
                all_results.append(process_cve(item))

        filename = "_".join(keywords) + ".xlsx"

    save_excel(all_results, filename)


if __name__ == "__main__":
    main()
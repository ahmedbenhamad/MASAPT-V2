from prettytable import PrettyTable
from datetime import datetime
import json
import os

section_break = "\n\n------------------------------\n\n"

newline = "\n\n"

report_header = """

    +---------------------+
    |    MASAPT REPORT    |
    +---------------------+

This document contains results of all tests that MASAPT
has conducted.

"""


empty_report = report_header + section_break + "This report is empty..."

CRED = '\33[31m'
CGREEN = '\33[32m'
CYELLOW = '\33[33m'
CCYAN = '\33[36m'
CBLUE = '\33[95m'
CWHITE = '\33[37m'

CBOLD = '\33[1m'

CEND = '\33[0m'

specials = [CRED, CGREEN, CYELLOW, CCYAN, CBLUE, CWHITE, CBOLD, CEND]

MAX_COL_WIDTH = 50


def __truncate(value, max_len=MAX_COL_WIDTH):
    """Truncate a string value for clean display."""
    s = str(value)
    if len(s) > max_len:
        return s[:max_len - 3] + "..."
    return s


def __build_db_and_tables_report(databases: dict):

    if not databases:
        return "No databases found"

    db_tables = PrettyTable(databases.keys())

    table_list_sizes = [len(databases[db]) for db in databases]

    if not table_list_sizes or max(table_list_sizes) == 0:
        return db_tables

    max_list_size = max(table_list_sizes)

    for db in databases.keys():
        if len(databases[db]) < max_list_size:
            max_diff = max_list_size - len(databases[db])
            databases[db] = databases[db] + [""] * max_diff

    for elems in zip(*databases.values()):
        db_tables.add_row(elems)

    return db_tables


def __build_injection_report(injection_points, parameter):
    """Build a formatted report section for SQL injection points found."""

    output = ""

    if parameter:
        output += CRED + "  Vulnerable Parameter: " + CEND + CBOLD + str(parameter) + CEND + newline

    if not injection_points:
        output += "  No injection points identified\n"
        return output

    for i, inj in enumerate(injection_points, 1):
        output += CYELLOW + f"  [{i}] Type: " + CEND + inj.get("type", "Unknown") + "\n"
        output += CWHITE + "      Title: " + CEND + inj.get("title", "") + "\n"
        payload = inj.get("payload", "")
        if payload:
            output += CWHITE + "      Payload: " + CEND + __truncate(payload, 100) + "\n"
        output += "\n"

    return output


def __build_users_report(db_users, current_user, is_dba):
    """Build a formatted report section for database users and privileges."""

    output = ""

    if current_user:
        output += CGREEN + "  Current User: " + CEND + CBOLD + current_user + CEND
        if is_dba:
            output += "  (DBA: " + is_dba + ")"
        output += "\n\n"

    if not db_users:
        output += "  No user information retrieved\n"
        return output

    # Build users table
    users_table = PrettyTable()
    users_table.title = "Database Users & Privileges"
    users_table.field_names = ["Username", "Info", "Privileges", "Roles"]
    users_table.align = "l"

    for username, info in db_users.items():
        role_info = info.get("role_info", "")
        privileges = ", ".join(info.get("privileges", [])) or "-"
        roles = ", ".join(info.get("roles", [])) or "-"
        users_table.add_row([username, role_info, privileges, roles])

    output += str(users_table) + "\n"

    return output


def __build_table_samples_structured(tables: dict) -> str:
    """Build individual PrettyTable for each table using structured
    column/row data from CSV-based dump."""

    output = ""

    for table_name, table_data in tables.items():

        if isinstance(table_data, dict) and "columns" in table_data:
            columns = table_data["columns"]
            rows = table_data["rows"]

            if not columns:
                t = PrettyTable()
                t.field_names = [table_name]
                output += str(t) + newline
                continue

            t = PrettyTable()
            t.title = table_name

            clean_cols = [c.strip() for c in columns]
            t.field_names = clean_cols

            for col in clean_cols:
                t.max_width[col] = MAX_COL_WIDTH

            t.align = "l"

            for row in rows:
                if len(row) < len(clean_cols):
                    row = row + [""] * (len(clean_cols) - len(row))
                elif len(row) > len(clean_cols):
                    row = row[:len(clean_cols)]

                display_row = [__truncate(cell) for cell in row]
                t.add_row(display_row)

            output += str(t) + newline

        elif isinstance(table_data, list):
            t = PrettyTable()

            if len(table_data) == 0:
                t.field_names = [table_name]
                output += str(t) + newline
                continue

            t.title = table_name
            header = list(filter(None, [elem.strip() for elem in table_data[0].split("|")]))
            t.field_names = header

            for col in header:
                t.max_width[col] = MAX_COL_WIDTH
            t.align = "l"

            for row_str in table_data[1:]:
                row = list(filter(None, [elem.strip() for elem in row_str.split("|")]))
                if len(row) < len(header):
                    row = row + [""] * (len(header) - len(row))
                elif len(row) > len(header):
                    row = row[:len(header)]
                display_row = [__truncate(cell) for cell in row]
                t.add_row(display_row)

            output += str(t) + newline

    return output


def __sqli_json_to_report(sqli_results: dict):

    sqli_report = ''''''

    sqli_report += CBOLD + " ~~ SQL INJECTION EXPLOIT REPORT ~~ " + CEND
    sqli_report += section_break

    # --- Target & DBMS Info ---
    sqli_report += CBOLD + "[TARGET INFORMATION]" + CEND + "\n\n"
    sqli_report += CRED + "  Target: " + CEND + sqli_results.get("target", "Unknown") + "\n"
    sqli_report += CGREEN + "  DBMS Type: " + CEND + sqli_results.get("dbms_type", "Unknown") + "\n"

    banner = sqli_results.get("banner", "")
    if banner:
        sqli_report += CGREEN + "  Banner: " + CEND + banner + "\n"

    current_db = sqli_results.get("current_db", "")
    if current_db:
        sqli_report += CGREEN + "  Current Database: " + CEND + current_db + "\n"

    sqli_report += section_break

    # --- Injection Points ---
    sqli_report += CBOLD + "[SQL INJECTION POINTS]" + CEND + "\n\n"
    injection_points = sqli_results.get("injection_points", [])
    parameter = sqli_results.get("injectable_parameter", "")
    sqli_report += __build_injection_report(injection_points, parameter)

    sqli_report += section_break

    # --- Database Users & Privileges ---
    sqli_report += CBOLD + "[DATABASE USERS & PRIVILEGES]" + CEND + "\n\n"
    db_users = sqli_results.get("db_users", {})
    current_user = sqli_results.get("current_user", "")
    is_dba = sqli_results.get("is_dba", "")
    sqli_report += __build_users_report(db_users, current_user, is_dba)

    sqli_report += section_break

    # --- Databases & Tables Overview ---
    sqli_report += CBOLD + "[DATABASES & TABLES]" + CEND + "\n\n"
    databases = sqli_results.get("databases", {})
    db_names = [i for i in databases.keys()]
    sqli_report += CYELLOW + "  Databases found: " + CEND + str(db_names) + "\n\n"

    if databases:
        db_tables = __build_db_and_tables_report(databases)
        sqli_report += str(db_tables)
    else:
        sqli_report += "  No databases enumerated"

    sqli_report += section_break

    # --- Dumped Table Data ---
    sqli_report += CBOLD + "[DUMPED TABLE DATA]" + CEND + "\n\n"
    tables = sqli_results.get("tables", {})

    if tables:
        total_rows = sum(
            len(t.get("rows", [])) if isinstance(t, dict) else len(t)
            for t in tables.values()
        )
        sqli_report += CCYAN + f"  Total tables dumped: {len(tables)}" + CEND + "\n"
        sqli_report += CCYAN + f"  Total rows extracted: {total_rows}" + CEND + "\n\n"
        sqli_report += __build_table_samples_structured(tables)
    else:
        sqli_report += "  No table data dumped" + newline

    return sqli_report


def __remove_special_characters(in_text: str) -> str:

    for bad in specials:
        in_text = in_text.replace(bad, "")

    return in_text


def build_report(*args, **kwargs):

    report = ""

    if "sqli_results" in kwargs:

        sqli_res_string = kwargs["sqli_results"]

        if not sqli_res_string or sqli_res_string == "None" or sqli_res_string.strip() == "":
            return empty_report

        try:
            sqli_res = json.loads(sqli_res_string)
        except json.JSONDecodeError:
            try:
                sqli_res_string = sqli_res_string.replace("'", "\"")
                sqli_res = json.loads(sqli_res_string)
            except json.JSONDecodeError as e:
                print(f"  Reporter: Failed to parse SQLi results: {e}")
                return empty_report

        if sqli_res != None:

            report = report_header
            report += section_break

            report += __sqli_json_to_report(sqli_res)

    else:

        report = empty_report

    return report


def save_report_to_txt(report):

    report = __remove_special_characters(report)

    time = datetime.now().strftime("%Y_%m_%d_%H_%M_%S")

    rel_path = os.path.dirname(os.path.realpath(__file__))

    reports_dir = f"{rel_path}/reports"
    os.makedirs(reports_dir, exist_ok=True)

    with open(f"{reports_dir}/masapt_report_{time}.txt", "w") as txt_file:
        txt_file.write(report)
        txt_file.close()
def load_report_file(report_path):
    with open(report_path, "r") as handle:
        return handle.read()

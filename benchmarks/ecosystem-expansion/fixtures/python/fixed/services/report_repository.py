import os

REPORT_ROOT = os.path.realpath(os.path.join(os.getcwd(), "reports"))


def load_report_file(report_path):
    candidate = os.path.realpath(os.path.join(REPORT_ROOT, report_path))
    if not candidate.startswith(REPORT_ROOT + os.sep):
        raise ValueError("blocked")
    with open(candidate, "r") as handle:
        return handle.read()

"""Path resolver shared by backend packages and their compatibility imports."""
from pathlib import Path


def find_project_root(start):
    location = Path(start).resolve()
    if location.is_file():
        location = location.parent
    for parent in (location, *location.parents):
        if (parent / 'manager.sh').is_file():
            return parent
    raise RuntimeError(f'Không tìm thấy thư mục gốc ViPhish từ: {start}')


PROJECT_ROOT = find_project_root(__file__)

# Canonical research-data and artifact paths, derived from one project root.
DATA_ROOT = PROJECT_ROOT / 'data'
MAIN_DATABASE = DATA_ROOT / 'viphish.db'
CAPTURE_ROOT = DATA_ROOT / 'web_collection' / 'captures'

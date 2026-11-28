"""District gazetteer and geospatial helpers.

The gazetteer is a compact, representative subset of Indian districts with approximate
centroids. A production deployment would load the full LGD (Local Government Directory)
district master and bank cash-point registry instead; every other module only depends on
``DISTRICTS``/``INDEX``/``DIST_KM`` so swapping the source is a local change.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np


@dataclass(frozen=True)
class District:
    code: str
    name: str
    state: str
    state_code: str
    lat: float
    lon: float
    pop: float  # relative population / digital-payment weight


_RAW = [
    ("DL-NDL", "New Delhi", "Delhi", "DL", 28.61, 77.21, 10),
    ("MH-MUM", "Mumbai", "Maharashtra", "MH", 19.08, 72.88, 10),
    ("MH-THN", "Thane", "Maharashtra", "MH", 19.22, 72.98, 6),
    ("MH-PUN", "Pune", "Maharashtra", "MH", 18.52, 73.86, 6),
    ("MH-NAG", "Nagpur", "Maharashtra", "MH", 21.15, 79.09, 3),
    ("KA-BLR", "Bengaluru Urban", "Karnataka", "KA", 12.97, 77.59, 9),
    ("KA-MYS", "Mysuru", "Karnataka", "KA", 12.30, 76.64, 2),
    ("TG-HYD", "Hyderabad", "Telangana", "TG", 17.39, 78.49, 8),
    ("TN-CHN", "Chennai", "Tamil Nadu", "TN", 13.08, 80.27, 7),
    ("TN-CBE", "Coimbatore", "Tamil Nadu", "TN", 11.02, 76.96, 3),
    ("WB-KOL", "Kolkata", "West Bengal", "WB", 22.57, 88.36, 7),
    ("WB-NAD", "Nadia", "West Bengal", "WB", 23.47, 88.55, 2),
    ("GJ-AMD", "Ahmedabad", "Gujarat", "GJ", 23.02, 72.57, 6),
    ("GJ-SUR", "Surat", "Gujarat", "GJ", 21.17, 72.83, 5),
    ("RJ-JAI", "Jaipur", "Rajasthan", "RJ", 26.91, 75.79, 5),
    ("RJ-BTP", "Bharatpur", "Rajasthan", "RJ", 27.22, 77.49, 2),
    ("RJ-ALW", "Alwar", "Rajasthan", "RJ", 27.55, 76.60, 2),
    ("HR-GGN", "Gurugram", "Haryana", "HR", 28.46, 77.03, 4),
    ("HR-FBD", "Faridabad", "Haryana", "HR", 28.41, 77.32, 3),
    ("HR-NUH", "Nuh", "Haryana", "HR", 28.10, 77.00, 1),
    ("UP-LKO", "Lucknow", "Uttar Pradesh", "UP", 26.85, 80.95, 5),
    ("UP-GBN", "Gautam Buddh Nagar", "Uttar Pradesh", "UP", 28.54, 77.39, 4),
    ("UP-MTR", "Mathura", "Uttar Pradesh", "UP", 27.49, 77.67, 2),
    ("UP-KNP", "Kanpur Nagar", "Uttar Pradesh", "UP", 26.45, 80.33, 4),
    ("UP-VNS", "Varanasi", "Uttar Pradesh", "UP", 25.32, 82.97, 3),
    ("JH-RAN", "Ranchi", "Jharkhand", "JH", 23.34, 85.31, 3),
    ("JH-DHN", "Dhanbad", "Jharkhand", "JH", 23.80, 86.43, 2),
    ("JH-JAM", "Jamtara", "Jharkhand", "JH", 23.96, 86.80, 1),
    ("JH-DEO", "Deoghar", "Jharkhand", "JH", 24.48, 86.69, 1),
    ("JH-GIR", "Giridih", "Jharkhand", "JH", 24.19, 86.30, 1),
    ("BR-PAT", "Patna", "Bihar", "BR", 25.59, 85.14, 5),
    ("BR-NAL", "Nalanda", "Bihar", "BR", 25.13, 85.45, 2),
    ("BR-NAW", "Nawada", "Bihar", "BR", 24.88, 85.54, 1),
    ("MP-BPL", "Bhopal", "Madhya Pradesh", "MP", 23.26, 77.41, 3),
    ("MP-IND", "Indore", "Madhya Pradesh", "MP", 22.72, 75.86, 4),
    ("KL-EKM", "Ernakulam", "Kerala", "KL", 9.98, 76.28, 3),
    ("KL-TVM", "Thiruvananthapuram", "Kerala", "KL", 8.52, 76.94, 3),
    ("AP-VSP", "Visakhapatnam", "Andhra Pradesh", "AP", 17.69, 83.22, 3),
    ("AP-NTR", "NTR (Vijayawada)", "Andhra Pradesh", "AP", 16.51, 80.65, 3),
    ("OD-KHO", "Khordha", "Odisha", "OD", 20.30, 85.82, 3),
    ("PB-LDH", "Ludhiana", "Punjab", "PB", 30.90, 75.85, 3),
    ("CH-CHD", "Chandigarh", "Chandigarh", "CH", 30.73, 76.78, 2),
    ("AS-KMM", "Kamrup Metropolitan", "Assam", "AS", 26.14, 91.74, 2),
    ("UK-DDN", "Dehradun", "Uttarakhand", "UK", 30.32, 78.03, 2),
    ("GA-NGO", "North Goa", "Goa", "GA", 15.50, 73.83, 1),
    ("CG-RPR", "Raipur", "Chhattisgarh", "CG", 21.25, 81.63, 2),
]

DISTRICTS: tuple[District, ...] = tuple(District(*row) for row in _RAW)
N_DISTRICTS = len(DISTRICTS)
INDEX: dict[str, int] = {d.code: i for i, d in enumerate(DISTRICTS)}
STATES: dict[str, str] = {}
for _d in DISTRICTS:
    STATES.setdefault(_d.state_code, _d.state)

LATS = np.array([d.lat for d in DISTRICTS])
LONS = np.array([d.lon for d in DISTRICTS])


def haversine_km(lat1, lon1, lat2, lon2):
    """Great-circle distance in km. Works element-wise on numpy arrays."""
    lat1, lon1, lat2, lon2 = map(np.radians, (lat1, lon1, lat2, lon2))
    a = np.sin((lat2 - lat1) / 2) ** 2 + np.cos(lat1) * np.cos(lat2) * np.sin((lon2 - lon1) / 2) ** 2
    return 2 * 6371.0 * np.arcsin(np.sqrt(np.clip(a, 0.0, 1.0)))


DIST_KM: np.ndarray = haversine_km(LATS[:, None], LONS[:, None], LATS[None, :], LONS[None, :])


def nearest_district(lat: float, lon: float) -> int:
    return int(np.argmin(haversine_km(lat, lon, LATS, LONS)))


def district_dict(idx: int) -> dict:
    d = DISTRICTS[idx]
    return {"code": d.code, "name": d.name, "state": d.state, "state_code": d.state_code, "lat": d.lat, "lon": d.lon}

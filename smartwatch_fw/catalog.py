"""Wearable catalogue and acquisition categories."""
INTERFACES = {
 "device": ("Extracted Data", "Structured wearable data exports and archives.",
            ".csv · .xlsx · .db / .sqlite · .zip · .tar · JSON health/activity exports", []),
 "cloud": ("Companion app data", "App backup, decompiled app, or both.",
           "App backup · Decompiled app · App backup + decompiled app", []),
 "network": ("Network logs", "Previously captured BLE or device-traffic logs.",
            "BLE logs · Device traffic (.pcap/.pcapng)", []),
 "live": ("Live Data Acquisition", "Explicitly opt in to an authorised, local device acquisition.",
          "Android ADB or iPhone encrypted logical backup", []),
}
ACQUISITION_SUBTYPES = {
    "device": [
        "CSV health/activity export",
        "XLSX health/activity export",
        "ZIP archive",
        "TAR archive",
        "JSON health/activity export",
        "SQLite database (.db)",
    ],
    "cloud": [
        "App backup",
        "Decompiled app",
        "App backup + decompiled app",
    ],
    "network": ["BLE logs", "Device traffic"],
    "live": ["Connect your device"],
}
# family: (type, examples, companion app, device route, cloud route, network route)
FAMILIES = {
 "Apple Watch": ("smartwatch", "Series, SE, Ultra", "Health / Watch (iPhone)", "No user-accessible storage", "Health 'Export All Health Data' export.xml; iCloud via legal process", "Bluetooth logging profile / sysdiagnose; links are encrypted"),
 "Fitbit / Google Pixel Watch": ("smartwatch/band", "Charge, Inspire, Sense, Versa, Pixel Watch", "Fitbit / Google Health app", "No user-accessible storage", "Google Takeout JSON (heart_rate-*.json, steps-*.json)", "Android HCI snoop; proprietary sync"),
 "Garmin": ("smartwatch", "Forerunner, Fenix, Venu, Vivo*", "Garmin Connect", "USB mass storage: GARMIN/Activity/*.fit, Monitor/*.fit", "Garmin Connect bulk export (FIT/JSON)", "Android HCI snoop; Garmin protocol proprietary"),
 "Samsung Galaxy Watch / Fit": ("smartwatch/band", "Galaxy Watch, Galaxy Fit", "Samsung Health / Galaxy Wearable", "No user-accessible storage", "Samsung Health data download; app database from phone", "Android HCI snoop"),
 "Huawei / Honor": ("smartwatch/band", "Watch GT, Band", "Huawei Health", "Limited; MTP on some", "Huawei Health data request", "Android HCI snoop; proprietary protocol"),
 "Xiaomi Mi/Redmi Band & Watch": ("band/smartwatch", "Mi Band, Smart Band, Redmi Watch", "Mi Fitness / Zepp Life / Gadgetbridge", "No user-accessible storage", "Gadgetbridge DB export; Mi Fitness export", "Android HCI snoop (encrypted payload on newer bands)"),
 "Amazfit / Zepp": ("smartwatch/band", "GTR, GTS, Bip, T-Rex", "Zepp", "No user-accessible storage", "Zepp data export; Gadgetbridge DB", "Android HCI snoop"),
 "Polar": ("watch/strap", "Vantage, Grit, H10", "Polar Flow", "USB: sessions via Flow sync; some mass storage", "Polar Flow / AccessLink export (JSON/TCX/GPX)", "Standard BLE Heart Rate Service 0x180D (H10 etc.)"),
 "Suunto": ("sports watch", "Suunto 5/9/Race", "Suunto app", "USB via SuuntoLink", "App export (FIT/GPX)", "Android HCI snoop"),
 "Coros": ("sports watch", "Pace, Apex, Vertix", "Coros app", "USB mass storage on some", "FIT export", "Android HCI snoop"),
 "Withings": ("hybrid watch/scale", "ScanWatch, Steel HR", "Health Mate", "No user-accessible storage", "Health Mate CSV export", "Android HCI snoop"),
 "Oura Ring": ("smart ring", "Gen 2/3/4", "Oura app", "None", "Oura cloud export (JSON/CSV)", "Android HCI snoop; encrypted"),
 "Whoop": ("strap", "4.0, MG", "Whoop app", "None", "Whoop data export (CSV)", "Android HCI snoop"),
 "Ultrahuman Ring": ("smart ring", "Ring Air", "Ultrahuman app", "None", "App export", "Android HCI snoop"),
 "Wear OS (Fossil, TicWatch, OnePlus Watch 2, Mobvoi)": ("smartwatch", "Fossil Gen 6, TicWatch Pro", "Google Health / vendor app", "ADB access if debugging was enabled; app databases", "Google Takeout / vendor export", "Android HCI snoop"),
 "Noise / boAt / Fire-Boltt (budget Indian brands)": ("smartwatch/band", "ColorFit, Wave, Ninja", "Noise Fit / boAt Crest / Fire-Boltt Ring app (often rebranded ODM apps: Da Fit, Gloryfit)", "Usually none; some expose limited storage", "App database from phone; cloud export rare", "Android HCI snoop; protocols are ODM-proprietary"),
 "OnePlus / realme / OPPO Band": ("band", "Band, Band 2", "HeyTap Health", "None", "App data export", "Android HCI snoop"),
 "Pebble / Core Devices": ("smartwatch", "Pebble 2, Time, Core 2", "Pebble / Rebble app", "Developer connection (PebbleKit)", "Rebble services", "Android HCI snoop"),
 "Casio G-Shock / Pro Trek": ("sports watch", "G-Shock Move, GBD", "Casio Watches", "None", "App export", "Android HCI snoop"),
 "Children's GPS watches": ("GPS tracker watch", "Various ODM brands", "Vendor app / SMS", "SIM card / SD card in some", "Vendor cloud (location history)", "Cellular/MQTT traffic to vendor servers"),
 "BLE heart-rate strap / generic sensor": ("sensor", "Polar H10, Wahoo TICKR, others", "Any", "None", "App export", "Standard BLE Heart Rate Service decodes directly"),
 "Unknown / other wearable": ("unknown", "-", "-", "Use 'Extracted Data' or 'Live Data Acquisition'", "Use 'Extracted Data' or 'Live Data Acquisition'", "Use 'Extracted Data' or 'Live Data Acquisition'"),
}
def family_rows():
    return [{"Wearable family": k, "Type": v[0], "Examples": v[1], "Companion app": v[2]} for k, v in FAMILIES.items()]
def family_route(family, iface):
    v = FAMILIES[family]; return {
        "device": v[3],
        "cloud": v[4],
        "network": v[5],
        "live": "Requires explicit opt-in, legal authority confirmation, device inspection, and a separate proceed confirmation",
    }.get(iface, "Any file type is accepted")

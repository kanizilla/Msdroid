import pandas as pd

# Sensitive API keywords
SENSITIVE_KEYWORDS = [

    # 📩 SMS & Messaging
    "READ_SMS", "RECEIVE_SMS", "SEND_SMS",
    "SmsManager", "getMessagesFromIcc",

    # 👥 Contacts
    "READ_CONTACTS", "WRITE_CONTACTS",

    # 📞 Call Logs
    "READ_CALL_LOG", "WRITE_CALL_LOG",
    "PROCESS_OUTGOING_CALLS",

    # 📍 Location
    "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
    "getLastKnownLocation", "requestLocationUpdates",
    "LocationManager", "FusedLocationProviderClient",

    # 📱 Device Identifiers
    "getDeviceId", "getSubscriberId",
    "getSimSerialNumber", "ANDROID_ID",
    "Build.SERIAL",

    # 🎙️ Audio / Camera
    "RECORD_AUDIO", "MediaRecorder",
    "CAMERA", "Camera2",

    # 🗂️ Storage
    "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
    "openFileInput", "openFileOutput",

    # 👤 Accounts
    "GET_ACCOUNTS", "AccountManager",

    # 🧠 Sensors
    "BODY_SENSORS", "SensorManager",

    # 🧾 Clipboard
    "ClipboardManager",

    # 🖥️ Usage Stats
    "UsageStatsManager"
]


# Sink / Dangerous API keywords
SINK_KEYWORDS = [

    # 🌐 Network / Internet
    "INTERNET", "HttpURLConnection", "HttpsURLConnection",
    "URLConnection", "Socket", "DatagramSocket",
    "OkHttpClient", "Retrofit",
    "ApacheHttpClient",

    # 📤 SMS / Call misuse
    "sendTextMessage", "sendMultipartTextMessage",
    "ACTION_CALL", "ACTION_DIAL",

    # 💾 File Write
    "FileOutputStream", "FileWriter",
    "BufferedWriter", "openFileOutput",

    # 📡 IPC / Broadcast
    "sendBroadcast", "sendOrderedBroadcast",
    "PendingIntent",

    # 🧬 Dynamic Code Loading (VERY IMPORTANT)
    "DexClassLoader", "PathClassLoader",
    "loadClass",

    # 🔐 Crypto / Obfuscation (with others = danger)
    "Cipher", "SecretKeySpec",
    "MessageDigest", "Base64",

    # 🌍 WebView Abuse
    "WebView", "loadUrl",
    "addJavascriptInterface",

    # 🧠 Reflection (evasion)
    "java.lang.reflect",
    "Method.invoke"
]



def is_sensitive(api_name):
    return any(key in api_name for key in SENSITIVE_KEYWORDS)


def is_sink(api_name):
    return any(key in api_name for key in SINK_KEYWORDS)


def map_api_features(df):
    print("[*] Mapping API features...")

    df["is_sensitive"] = df["api"].apply(is_sensitive).astype(int)
    df["is_sink"] = df["api"].apply(is_sink).astype(int)

    print("[*] Feature mapping completed")
    return df


if __name__ == "__main__":
    from load_dataset import load_datasets

    data = load_datasets(
        "../data/drebin.csv",
        "../data/benign.csv"
    )

    data = map_api_features(data)
    print(data[["api", "is_sensitive", "is_sink", "label"]].head())

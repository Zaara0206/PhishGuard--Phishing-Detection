import streamlit as st
import pandas as pd
import joblib
import re
import ipaddress

from urllib.parse import urlparse

# Load the trained Random Forest model
model_artifact = joblib.load("phishing_rf_model.pkl")

model = model_artifact["model"]
feature_names = model_artifact["feature_names"]

# Page configuration
st.set_page_config(
    page_title="PhishGuard",
    page_icon="🛡️",
    layout="centered"
)

# Custom CSS styling
st.markdown("""
<style>

.stApp {
    background-color: #0b1120;
    color: #ffffff;
}

h1 {
    color: #60a5fa;
    text-align: center;
    font-size: 42px !important;
}

h2, h3 {
    color: #c4b5fd;
}

p, label {
    color: #cbd5e1;
}

.stTextInput input {
    background-color: #172033;
    color: white;
    border: 1px solid #3b82f6;
    border-radius: 10px;
}

.stButton button {
    background: linear-gradient(90deg, #2563eb, #7c3aed);
    color: white;
    border: none;
    border-radius: 10px;
    padding: 10px 25px;
    font-weight: bold;
    width: 100%;
}

.stButton button:hover {
    border: 1px solid #60a5fa;
    color: white;
}

[data-testid="stMetric"] {
    background-color: #172033;
    border: 1px solid #334155;
    padding: 18px;
    border-radius: 12px;
}

/* Dashboard cards */
.custom-card {
    background: linear-gradient(145deg, #172033, #111827);
    border: 1px solid #293b59;
    border-radius: 15px;
    padding: 22px;
    text-align: center;
    min-height: 125px;
}

.card-title {
    color: #94a3b8;
    font-size: 13px;
    text-transform: uppercase;
    letter-spacing: 1px;
}

.card-value {
    color: #60a5fa;
    font-size: 23px;
    font-weight: bold;
    margin-top: 12px;
}

.scanner-panel {
    background: linear-gradient(145deg, #172033, #131c30);
    border: 1px solid #3b82f6;
    border-radius: 18px;
    padding: 25px;
    margin-top: 20px;
    margin-bottom: 20px;
}

.section-heading {
    color: #93c5fd;
    font-size: 22px;
    font-weight: bold;
    margin-bottom: 8px;
}

.small-description {
    color: #94a3b8;
    font-size: 14px;
}

.footer {
    text-align: center;
    color: #64748b;
    font-size: 12px;
    padding: 25px;
    border-top: 1px solid #293b59;
    margin-top: 35px;
}


</style>
""", unsafe_allow_html=True)


st.title("🛡️ PHISHGUARD")

st.markdown(
    "<p style='text-align:center; color:#94a3b8;'>"
    "AI-POWERED PHISHING WEBSITE DETECTION SYSTEM"
    "</p>",
    unsafe_allow_html=True
)

st.divider()

# Dashboard overview cards

col1, col2, col3 = st.columns(3)

with col1:
    st.markdown("""
    <div class="custom-card">
        <div class="card-title">Detection Engine</div>
        <div class="card-value">Random Forest</div>
    </div>
    """, unsafe_allow_html=True)

with col2:
    st.markdown("""
    <div class="custom-card">
        <div class="card-title">URL Features</div>
        <div class="card-value">15 Features</div>
    </div>
    """, unsafe_allow_html=True)

with col3:
    st.markdown("""
    <div class="custom-card">
        <div class="card-title">Analysis Mode</div>
        <div class="card-value">Real-time</div>
    </div>
    """, unsafe_allow_html=True)

st.write("")


st.write(
    "Enter a website URL below to analyse it "
    "and determine whether it may be legitimate or phishing."
)

def extract_features(url):

    url = str(url).strip().lower()

    # Handle URLs without a scheme
    if "://" not in url:
        parsed = urlparse("//" + url)
    else:
        parsed = urlparse(url)

    hostname = parsed.hostname or ""
    path = parsed.path or ""

    # Count subdomains
    host_parts = hostname.split(".")
    subdomain_count = max(0, len(host_parts) - 2)

    # Check whether hostname is an IP address
    try:
        ipaddress.ip_address(hostname)
        has_ip = 1
    except ValueError:
        has_ip = 0

    # Suspicious keywords
    suspicious_words = [
        "login", "verify", "account", "update", "secure",
        "banking", "signin", "password", "confirm"
    ]

    has_suspicious_keyword = int(
        any(word in url for word in suspicious_words)
    )

    features = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "count_dots": url.count("."),
        "count_hyphens": url.count("-"),
        "count_at": url.count("@"),
        "count_question": url.count("?"),
        "count_equal": url.count("="),
        "count_digits": sum(c.isdigit() for c in url),
        "count_percent": url.count("%"),
        "count_double_slash": url.count("//"),
        "subdomain_count": subdomain_count,
        "has_https": int(parsed.scheme == "https"),
        "has_ip": has_ip,
        "has_suspicious_keyword": has_suspicious_keyword
    }

    return features

# URL input section

# URL input section

# URL Scanner section

st.markdown("""
<div class="scanner-panel">
    <div class="section-heading">
        🔍 Website Security Scanner
    </div>
    <div class="small-description">
        Enter a URL below to analyse its characteristics
        and detect potential phishing threats.
    </div>
</div>
""", unsafe_allow_html=True)

url = st.text_input(
    "Website URL",
    placeholder="https://example.com",
    label_visibility="collapsed"
)



if st.button("Check Website"):

    if not url.strip():
        st.warning("Please enter a website URL.")

    else:
        parsed_url = urlparse(
            url if "://" in url else "//" + url
        )

        if not parsed_url.hostname or "." not in parsed_url.hostname:
            st.warning("Please enter a valid website URL.")

        else:
            features = extract_features(url)

            input_df = pd.DataFrame([features])
            input_df = input_df[feature_names]

            prediction = model.predict(input_df)[0]
            probabilities = model.predict_proba(input_df)[0]
            phishing_score = probabilities[1] * 100

            st.markdown("---")
            st.markdown("## 📊 Security Analysis Result")

            if prediction == 1:
                st.markdown(f"""
                <div style="
                    background: linear-gradient(135deg, #3b111b, #251321);
                    border: 1px solid #ef4444;
                    border-radius: 16px;
                    padding: 25px;
                    text-align: center;
                ">
                    <div style="font-size:45px;">⚠️</div>
                    <h2 style="color:#f87171;">PHISHING DETECTED</h2>
                    <p style="color:#fecaca;">
                        This URL has characteristics associated with phishing websites.
                    </p>
                    <h1 style="color:#f87171;">{phishing_score:.2f}%</h1>
                    <p style="color:#cbd5e1;">Model-estimated phishing score</p>
                </div>
                """, unsafe_allow_html=True)

            else:
                st.markdown(f"""
                <div style="
                    background: linear-gradient(135deg, #102c27, #142b35);
                    border: 1px solid #22c55e;
                    border-radius: 16px;
                    padding: 25px;
                    text-align: center;
                ">
                    <div style="font-size:45px;">✅</div>
                    <h2 style="color:#4ade80;">NO PHISHING DETECTED</h2>
                    <p style="color:#bbf7d0;">
                        The model classified this URL as legitimate.
                    </p>
                    <h1 style="color:#4ade80;">{phishing_score:.2f}%</h1>
                    <p style="color:#cbd5e1;">Model-estimated phishing score</p>
                </div>
                """, unsafe_allow_html=True)

            st.caption(
                "This prediction is based on URL features only. "
                "A legitimate classification does not guarantee website safety."
            )

            st.write("### Phishing Risk Indicator")
            st.progress(int(phishing_score))
            st.caption(
                f"Model-estimated phishing score: {phishing_score:.2f}%"
            )

            with st.expander("View URL Analysis"):
                st.write("Extracted features from the entered URL:")

                feature_df = pd.DataFrame(
                    list(features.items()),
                    columns=["Feature", "Value"]
                )

                st.dataframe(
                    feature_df,
                    use_container_width=True,
                    hide_index=True
                )




        # How PhishGuard works

        st.divider()

        st.markdown("## ⚙️ How PhishGuard Works")

        col1, col2, col3 = st.columns(3)

        with col1:
            st.markdown("### 01")
            st.markdown("**URL Analysis**")
            st.caption(
                "The submitted URL is analysed to extract "
                "15 numerical characteristics."
            )

        with col2:
            st.markdown("### 02")
            st.markdown("**Machine Learning**")
            st.caption(
                "The extracted features are processed "
                "by our trained Random Forest model."
            )

        with col3:
            st.markdown("### 03")
            st.markdown("**Risk Prediction**")
            st.caption(
                "The model predicts whether the URL "
                "is legitimate or potentially phishing."
            )

        # Footer

        st.markdown("""
        <div class="footer">
            🛡️ PHISHGUARD | Machine Learning Based Phishing Detection
            <br><br>
            Built with Python, Scikit-learn and Streamlit
            <br><br>
            Predictions are estimates and do not guarantee website safety.
        </div>
        """, unsafe_allow_html=True)




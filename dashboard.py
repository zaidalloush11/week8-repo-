import streamlit as st
import pandas as pd
import requests
from ai_team import analyze_threat_log # <--- This is the magic link to CrewAI!

# 1. Page Setup
st.set_page_config(page_title="Threat Intel", page_icon="", layout="wide")
st.title(" Threat Intelligence Command Center")
st.markdown("Monitor network traffic and detect anomalies using Machine Learning.")

# 2. Load the Dataset
try:
    df = pd.read_csv("network_logs.csv")
    st.subheader("Recent Network Traffic Logs")
    st.dataframe(df.tail(15), use_container_width=True)
except FileNotFoundError:
    st.error("No network_logs.csv found.")

st.divider()

# 3. The Manual Scanner
st.subheader("AI Threat Scanner")
st.write("Enter network data below and send it to your Flask API to check for threats.")

col1, col2, col3 = st.columns(3)
with col1:
    bytes_sent = st.number_input("Bytes Sent", min_value=0, value=500)
with col2:
    bytes_received = st.number_input("Bytes Received", min_value=0, value=1000)
with col3:
    login_attempts = st.number_input("Login Attempts", min_value=0, value=1)

# 4. The Scan Button
if st.button("Scan Traffic", type="primary"):
    api_url = "http://127.0.0.1:5000/detect"
    payload = {
        "bytes_sent": bytes_sent,
        "bytes_received": bytes_received,
        "login_attempts": login_attempts
    }
    
    try:
        response = requests.post(api_url, json=payload)
        result = response.json()
        
        if result.get("prediction_code") == -1:
            st.error(f"**{result.get('status')}**")
            st.write("This pattern matches known attack vectors. Immediate investigation required.")
            
            # --- THIS IS THE PART THAT WAS MISSING! ---
            st.divider()
            st.subheader(" AI Incident Response Team")
            st.write("Agents are analyzing the log and writing a brief...")
            
            with st.spinner("Gemini AI is thinking..."):
                # This calls your ai_team.py file!
                final_report = analyze_threat_log(payload)
                
            st.success("Analysis Complete!")
            # This prints the AI's report on the screen
            st.info(final_report)
            # ------------------------------------------

        else:
            st.success(f" **{result.get('status')}**")
            st.write("This traffic looks perfectly normal.")
            
    except requests.exceptions.ConnectionError:
        st.warning("Could not connect to the API.")
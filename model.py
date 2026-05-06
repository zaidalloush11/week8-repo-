import pandas as pd
from sklearn.ensemble import IsolationForest
import pickle

print("1. Loading the network logs...")
df = pd.read_csv("network_logs.csv")

# 2. Feature Engineering
# Machine learning needs numbers. We will isolate the numerical behaviors.
features = ["bytes_sent", "bytes_received", "login_attempts"]
X = df[features]

print("2. Training the Isolation Forest AI...")
# contamination=0.05 tells the AI we expect roughly 5% of the data to be attacks
model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
model.fit(X)

print("3. Testing the model on the data...")
# The model returns 1 for normal traffic, and -1 for anomalies (attacks)
df['threat_status'] = model.predict(X)
anomalies = df[df['threat_status'] == -1]
print(f"   -> The AI found {len(anomalies)} suspicious network events!")

print("4. Saving the trained model...")
# We save the model as a .pkl file so our web API can use it later
with open("isolation_forest.pkl", "wb") as f:
    pickle.dump(model, f)

print(" isolation_forest.pkl saved successfully! Phase 2 is complete.")
import pandas as pd
import numpy as np
import random
from datetime import datetime, timedelta

# 1. Generate Normal Traffic
num_normal = 1000
normal_data = {
    "timestamp": [datetime.now() - timedelta(minutes=i) for i in range(num_normal)],
    "source_ip": [f"192.168.1.{random.randint(1, 100)}" for _ in range(num_normal)],
    "destination_ip": [f"10.0.0.{random.randint(1, 50)}" for _ in range(num_normal)],
    "bytes_sent": np.random.normal(500, 100, num_normal).clip(100),
    "bytes_received": np.random.normal(1000, 200, num_normal).clip(200),
    "login_attempts": np.random.choice([1, 2, 3], num_normal, p=[0.8, 0.15, 0.05])
}
df_normal = pd.DataFrame(normal_data)

# 2. Generate Anomalous Traffic (The Attacks!)
num_anomalies = 50
anomaly_data = {
    "timestamp": [datetime.now() - timedelta(minutes=random.randint(1, 1000)) for _ in range(num_anomalies)],
    "source_ip": [f"185.15.5.{random.randint(1, 50)}" for _ in range(num_anomalies)], # Outside IPs
    "destination_ip": ["10.0.0.99" for _ in range(num_anomalies)], # Targeting a specific internal server
    "bytes_sent": np.random.normal(15000, 2000, num_anomalies), # Massive data transfer (Exfiltration)
    "bytes_received": np.random.normal(8000, 1000, num_anomalies),
    "login_attempts": np.random.randint(20, 100, num_anomalies) # Brute-force attacks
}
df_anomalies = pd.DataFrame(anomaly_data)

# 3. Combine, Shuffle, and Save
df = pd.concat([df_normal, df_anomalies]).sample(frac=1).reset_index(drop=True)
df.to_csv("network_logs.csv", index=False)

print("network_logs.csv generated successfully with 1050 records!")
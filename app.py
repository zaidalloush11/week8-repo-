from flask import Flask, request, jsonify
import pickle
import pandas as pd

app = Flask(__name__)

# 1. Load your trained AI model when the server starts
print("Loading AI Model...")
with open("isolation_forest.pkl", "rb") as f:
    model = pickle.load(f)
print("Model loaded successfully!")

# 2. Create the /detect endpoint
@app.route('/detect', methods=['POST'])
def detect_threat():
    try:
        # Get the incoming network log data (in JSON format)
        data = request.get_json()

        # Extract the exact features the AI was trained on
        features = {
            "bytes_sent": [data.get("bytes_sent", 0)],
            "bytes_received": [data.get("bytes_received", 0)],
            "login_attempts": [data.get("login_attempts", 0)]
        }

        # Convert it to a format the AI understands (Pandas DataFrame)
        df = pd.DataFrame(features)

        # 3. Make the prediction! (1 = Normal, -1 = Anomaly/Attack)
        prediction = model.predict(df)[0]
        
        # Translate the number into a human-readable status
        if prediction == -1:
            status = "SUSPICIOUS ACTIVITY DETECTED"
        else:
            status = "Normal Traffic"

        # 4. Send the result back
        return jsonify({
            "status": status,
            "prediction_code": int(prediction),
            "original_data": data
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 400

if __name__ == '__main__':
    # Start the server on port 5000
    app.run(debug=True, port=5000)
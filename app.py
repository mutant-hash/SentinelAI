from database.db import get_all_alerts, update_alert_status
from flask import render_template
from flask import Flask, jsonify, request
from pathlib import Path
import pandas as pd

from detection.analyzer import analyze_logs
from detection.ml_detector import MLDetector


# Initialize Flask
app = Flask(__name__)

# Maximum uploaded CSV size: 25 MB
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024


# Home route
@app.route("/")
def home():
    return render_template("index.html")

# Health check
@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "status": "online",
        "application": "SentinelAI"
    })

# Update alert status
@app.route("/api/alerts/<alert_id>/status", methods=["PUT"])
def change_alert_status(alert_id):

    data = request.get_json()

    if not data or "status" not in data:
        return jsonify({"error": "Status is required"}), 400

    status = data["status"]

    allowed_statuses = ["New", "Acknowledged", "Resolved"]

    if status not in allowed_statuses:
        return jsonify({"error": "Invalid status"}), 400

    updated = update_alert_status(alert_id, status)

    if not updated:
        return jsonify({"error": "Alert not found"}), 404

    return jsonify({
        "message": "Alert status updated successfully",
        "alert_id": alert_id,
        "status": status
    })

# Rule-based login detection
@app.route("/api/login-alerts", methods=["GET"])
def login_alerts():

    try:
        alerts = analyze_logs()

        return jsonify({
            "success": True,
            "total_alerts": len(alerts),
            "alerts": alerts
        })

    except Exception as error:
        return jsonify({
            "success": False,
            "error": str(error)
        }), 500


@app.route("/api/alert-history", methods=["GET"])
def alert_history():

    try:

        # Retrieve alerts from SQLite
        alerts = get_all_alerts()

        return jsonify({
            "success": True,
            "total_alerts": len(alerts),
            "alerts": alerts
        })

    except Exception as error:

        return jsonify({
            "success": False,
            "error": str(error)
        }), 500

# Machine learning network detection
@app.route("/api/ml/analyze", methods=["POST"])
def ml_analyze():

    # Check whether a CSV file was uploaded
    if "file" not in request.files:
        return jsonify({
            "success": False,
            "error": "No CSV file uploaded."
        }), 400

    uploaded_file = request.files["file"]

    if uploaded_file.filename == "":
        return jsonify({
            "success": False,
            "error": "No file selected."
        }), 400

    if not uploaded_file.filename.lower().endswith(".csv"):
        return jsonify({
            "success": False,
            "error": "Only CSV files are supported."
        }), 400

    try:
        # Read uploaded network traffic
        network_data = pd.read_csv(uploaded_file)

        # Load the ML detector
        detector = MLDetector()

        # Analyze network traffic
        results = detector.analyze(network_data)

        # Calculate summary statistics
        total = len(results)
        attacks = sum(
            result["prediction"] == "ATTACK"
            for result in results
        )

        benign = total - attacks

        return jsonify({
            "success": True,
            "total_records": total,
            "attacks_detected": attacks,
            "benign_records": benign,
            "threshold": detector.threshold,
            "results": results
        })

    except ValueError as error:
        return jsonify({
            "success": False,
            "error": str(error)
        }), 400

    except Exception as error:
        return jsonify({
            "success": False,
            "error": str(error)
        }), 500


# Handle oversized uploads
@app.errorhandler(413)
def file_too_large(error):
    return jsonify({
        "success": False,
        "error": "File is too large. Maximum size is 25 MB."
    }), 413


# Start the application
if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )

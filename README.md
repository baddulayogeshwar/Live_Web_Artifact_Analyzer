# 🛡️ Live Web Artifact Analyzer

A web-based cybersecurity analysis tool designed to identify potential security threats in URLs and JavaScript code. The application provides risk scores, threat details, and real-time analysis results through a WebSocket connection between the frontend and Python backend.

## 📌 Project Overview

The **Live Web Artifact Analyzer** is a cybersecurity project that provides two main analysis features:

- **URL Threat Analysis:** Analyzes submitted URLs to identify potential malicious content, phishing attempts, and security risks.
- **JavaScript Code Analysis:** Examines JavaScript code for suspicious patterns, obfuscation techniques, and possible Cross-Site Scripting (XSS) indicators.

The application displays analysis results with risk scores, threat descriptions, and severity levels.

## ✨ Features

### 1. URL Analyzer
- Accepts user-submitted URLs.
- Performs potential URL threat analysis through the backend.
- Displays risk levels and risk scores.
- Shows detected security threats and their severity.

### 2. JavaScript Analyzer
- Accepts JavaScript code for analysis.
- Checks for suspicious code patterns.
- Displays an obfuscation score.
- Identifies potential malicious functions and security risks.

### 3. Real-Time Communication
- Uses WebSocket communication.
- Connects the frontend with the Python backend.
- Displays analysis results dynamically.
- Includes connection status and automatic reconnection.

### 4. User Interface
- Clean and responsive dashboard.
- Separate URL and JavaScript analysis tabs.
- Color-coded risk indicators.
- Easy-to-understand threat reports.

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| HTML5 | Web page structure |
| CSS3 | Styling and responsive interface |
| JavaScript | Frontend functionality |
| Python | Backend development |
| WebSocket | Real-time communication |

## 📂 Project Structure

```text
Live-Web-Artifact-Analyzer/
│
├── frontend/
│   └── index.html
│
├── backend/
│   ├── app.py
│   └── requirements.txt
│
└── README.md
```

*Note: The structure above is a suggested organization. Adjust the filenames and folders to match your actual project.*

## ⚙️ Installation and Setup

### Step 1: Clone the Repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
```

### Step 2: Navigate to the Project

```bash
cd Live-Web-Artifact-Analyzer
```

### Step 3: Install Backend Dependencies

```bash
cd backend
pip install -r requirements.txt
```

### Step 4: Start the Python Backend

```bash
python app.py
```

The backend should listen for WebSocket connections on:

```text
ws://localhost:8765
```

### Step 5: Open the Frontend

Open `frontend/index.html` in your web browser.

Make sure the Python backend is running before using the analyzers.

## 🚀 How to Use

1. Start the Python backend server.
2. Open the frontend in a browser.
3. Check the backend connection status.
4. Select the **URL Analyzer** tab to analyze a URL.
5. Select the **JavaScript Analyzer** tab to analyze JavaScript code.
6. View the risk score, detected threats, and analysis results.

## 🔒 Security Considerations

- This project is intended for educational and cybersecurity research purposes.
- Analysis results depend on the detection logic implemented in the backend.
- A low risk score does not guarantee that a URL or script is safe.
- Do not execute unknown or suspicious JavaScript code.
- Use safe rendering methods for untrusted analysis results.

## 🎯 Project Objectives

- Understand web security and cybersecurity concepts.
- Explore URL-based threat analysis.
- Identify suspicious JavaScript patterns.
- Implement real-time frontend and backend communication.
- Present security findings through a user-friendly dashboard.

## 🔮 Future Enhancements

- Integration with threat intelligence APIs.
- Advanced phishing URL detection.
- Database integration for analysis history.
- Downloadable security analysis reports.
- Improved detection algorithms.
- Interactive analytics dashboard.

## 👨‍💻 Author

**Baddula Yogeshwar

**Disclaimer:** This project is an educational prototype and should not be considered a replacement for professional cybersecurity solutions.

# VulnBank

A deliberately vulnerable Python/Flask web application designed for VAPT (Vulnerability Assessment and Penetration Testing) practice and security automation training.

⚠️ **WARNING: This application contains numerous severe security vulnerabilities (RCE, SQLi, XSS, etc.). Do not deploy this on the public internet or production environments. Run it only on your local machine or an isolated VM.**

## Setup & Run

1. Clone the repository
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Run the application:
   ```bash
   python app.py
   ```
4. Access at `http://127.0.0.1:5000`

## Vulnerabilities Included

This app contains 21 distinct vulnerabilities across major OWASP Top 10 categories, including:
- SQL Injection (Auth bypass & data extraction)
- Command Injection & RCE (SSTI, Pickle Deserialization)
- Cross-Site Scripting (Reflected & Stored)
- Broken Access Control (IDOR, Mass Assignment)
- XML External Entity (XXE)
- Business Logic Flaws (Negative transfers, coupon reuse)
- and more...

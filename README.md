# Digital Certificate Verification Platform

This is my final-year project. The goal of this project is to build a system that identifies fake certificates.

The system uses details such as Certificate IDs and QR codes to verify certificates against the data available in our database. Based on the matching data, the system determines whether a certificate is valid or invalid.

**Note:** The system can verify certificates only if their data is available in our database. We cannot guarantee the validity classification of certificates whose data is unknown or unavailable in our database.

## Features

- **Login and Authentication:** Users can register and log in using their credentials.

- **Dashboard:** Provides an overview of certificate verification activities and history, including the total number of certificates, valid certificates, revoked certificates, and other verification records.

- **Certificate Validation:** The main feature of the system. It checks the authenticity of a certificate using the available data in the database.

- **Public Verification Page:** Allows users to check the status of a certificate without logging in to the system. Some features may be limited for public users.

## Tech Stack

*To be added.*

## Setup & Run

### Windows

```bash
# 1. (Recommended) Create a virtual environment
python -m venv venv
venv\Scripts\activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the application
python app.py
```

### Linux

```bash
# 1. Create and activate a virtual environment
python3 -m venv .env
source .env/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the application
python3 app.py
```
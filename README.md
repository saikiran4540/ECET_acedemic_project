# ECET Academic Project: Phishing Detection System

A Django-based phishing detection system that identifies suspicious URLs and email addresses using an artificial neural network and a stacked machine-learning ensemble.

## Main Features

- User registration and login
- Automatic URL/email input detection
- Phishing or legitimate result with confidence score
- Detection history and filtering
- Downloadable CSV detection reports
- Administrator dashboard and dataset management
- ANN and stacked ensemble model support

## Project Structure

```text
accounts/           User authentication and profiles
admin_panel/        Administrator dashboards and management
detection/          URL/email analysis and detection history
reports/            Report generation
ml_models/          Training code and saved trained models
datasets/           Dataset files and dataset documentation
templates/          Django HTML templates
static/             CSS and JavaScript assets
phishing_system/    Django project settings and root URLs
```

## Technology Stack

- Python 3.10
- Django 4.2
- TensorFlow/Keras
- scikit-learn
- pandas and NumPy
- MySQL

## Setup on Windows

1. Open a terminal in the project directory:

```powershell
cd "C:\Users\pyasu\OneDrive\Desktop\Ecet_academic_project\phishing_detection_system (1)"
```

2. Create and activate a virtual environment:

```powershell
py -3.10 -m venv .venv
.venv\Scripts\Activate.ps1
```

3. Install dependencies:

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

4. Create a MySQL database named `phishing_detection_db`.

5. Update `phishing_system/settings.py` with your MySQL username and password. The default database configuration is for local MySQL development.

6. Apply database migrations:

```powershell
python manage.py migrate
```

7. Create an administrator account:

```powershell
python manage.py createsuperuser
```

8. Start the development server:

```powershell
python manage.py runserver
```

Open `http://127.0.0.1:8000/` in a browser.

## Using the Application

1. Register a user account or sign in.
2. Open the detection page.
3. Enter a complete URL such as `https://example.com` or an email address.
4. Submit the input for analysis.
5. Review the prediction, confidence score, and important features.
6. Open detection history to filter or download previous results.

## Model Files

The application loads trained artifacts from:

```text
ml_models/trained/
```

Required files:

- `ann_model.h5`
- `stacked_ensemble.pkl`
- `scaler.pkl`
- `metadata.json`

To retrain the model using the included dataset:

```powershell
python train_model.py
```

For dataset details, see [datasets/README.md](datasets/README.md).

## Research Documents

- `base_paper.pdf` - base research paper
- `Final_Documentation-batch8-1-80.pdf` - final project documentation
- `publish_paper_b8.pdf` - published paper
- `project_ppt.pptx` - project presentation

## Common Checks

Before running:

```powershell
python manage.py check
python manage.py migrate
python manage.py runserver
```

To collect static files for deployment:

```powershell
python manage.py collectstatic
```

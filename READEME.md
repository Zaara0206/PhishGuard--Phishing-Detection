#  PhishGuard – Phishing Website Detection System

PhishGuard is a machine learning-based web application that analyses URLs and predicts whether they are potentially legitimate or phishing websites.

The application uses a trained Random Forest classifier and a Streamlit dashboard to provide real-time URL analysis, phishing predictions and model-estimated risk scores.

## Application Preview

### PhishGuard Dashboard
![PhishGuard Dashboard](screenshots/dashboard.png)

### Phishing Detection Result
![Phishing Detection](screenshots/phishing-detection.png)

## Features

- URL-based phishing detection.
- Extraction of 15 numerical URL features.
- Random Forest machine learning classifier.
- Model-estimated phishing risk score.
- Interactive Streamlit dashboard.
- URL validation.
- Expandable URL feature analysis.

## Machine Learning Approach

The project follows these steps:

1. Dataset collection and preprocessing.
2. Removal of duplicate URLs.
3. Feature extraction from URLs.
4. Model training and evaluation.
5. Selection of the Random Forest classifier.
6. Integration of the trained model into a Streamlit application.

## Model Performance

The Random Forest model was evaluated using a domain-based train-test split to reduce domain overlap between training and testing data.

| Metric | Score |
|---|---:|
| Accuracy | 99.59% |
| Phishing Precision | 99.92% |
| Phishing Recall | 99.01% |
| Phishing F1-score | 99.47% |

These results reflect evaluation on the held-out domain-separated test set, before the final model was retrained on the complete dataset.

##  Technologies Used

- Python
- Pandas
- Scikit-learn
- Streamlit
- Joblib
- Google Colab
- PyCharm

## Project Structure

```text
phishingwebsite/
├── main.py
├── phishing_rf_model.pkl
├── requirements.txt
├── README.md
├── .gitignore
└── screenshots/
```

## Installation and Setup

1. Clone the repository:

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
```

2. Navigate to the project folder:

```bash
cd phishingwebsite
```

3. Install dependencies:

```bash
pip install -r requirements.txt
```

4. Run the Streamlit application:

```bash
python -m streamlit run main.py
```

## Disclaimer

PhishGuard analyses URL-based characteristics to estimate phishing risk. Predictions are not a guarantee of website safety. The model does not inspect website content or verify the live reputation of a domain.

## Author

Developed as a machine learning and cybersecurity project.
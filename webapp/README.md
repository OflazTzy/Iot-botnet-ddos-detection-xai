# DDoS Detection Web Application

Web application untuk deteksi serangan DDoS pada perangkat IoT Botnet menggunakan Random Forest dan SHAP.

## Features

✅ Upload file CSV untuk prediksi batch  
✅ Real-time prediction dengan visualisasi  
✅ SHAP feature importance untuk explainability  
✅ Confusion matrix & metrics evaluation  
✅ Cyber security themed modern UI  
✅ Responsive design

## Tech Stack

- **Backend**: Flask (Python)
- **Frontend**: HTML5, CSS3, JavaScript
- **ML**: Random Forest (scikit-learn)
- **Explainability**: SHAP
- **Visualization**: Matplotlib, Seaborn

## Installation

1. **Create virtual environment**:

```bash
python -m venv venv
venv\Scripts\activate  # Windows
```

2. **Install dependencies**:

```bash
pip install -r requirements.txt
```

3. **Copy model file**:
   Copy `randomforest_model.pkl` ke folder `models/`

4. **Run application**:

```bash
python app.py
```

5. **Open browser**:
   Navigate to `http://localhost:5000`

## Project Structure

```
webapp/
├── app.py                      # Flask application
├── requirements.txt            # Python dependencies
├── models/
│   └── randomforest_model.pkl # Trained RF model
├── static/
│   ├── css/
│   │   └── style.css          # Cyber security theme
│   ├── js/
│   │   └── main.js            # Frontend JavaScript
│   └── uploads/               # Temporary uploads
└── templates/
    ├── base.html              # Base template
    ├── home.html              # Landing page
    └── predict.html           # Prediction interface
```

## Usage

1. Navigate to **Prediksi** page
2. Upload CSV file with network flow data
3. Click **Mulai Prediksi**
4. View results:
   - Summary statistics
   - Confusion matrix (if labels provided)
   - SHAP feature importance
   - Sample predictions

## CSV Format

The CSV file must contain these **10 required features**:

| Feature                   | Type  | Description                                                |
| ------------------------- | ----- | ---------------------------------------------------------- |
| `conn_state`              | int   | Label-encoded connection state                             |
| `orig_ip_bytes`           | float | Originator IP layer bytes                                  |
| `duration_pkts_ratio`     | float | Engineered: duration / (orig_pkts + resp_pkts)             |
| `orig_pkts_per_sec`       | float | Engineered: orig_pkts / duration                           |
| `orig_bytes_per_pkt`      | float | Engineered: orig_bytes / orig_pkts                         |
| `orig_overhead_ratio`     | float | Engineered: (orig_ip_bytes - orig_payload) / orig_ip_bytes |
| `duration`                | float | Connection duration in seconds                             |
| `orig_pkts`               | int   | Number of originator packets                               |
| `proto_state_interaction` | float | Engineered: proto \* conn_state                            |
| `orig_payload`            | float | Originator payload bytes                                   |

**Optional columns** (for evaluation):

- `binary_label` (int): 0=Benign, 1=DDoS
- `malware` (str): Malware variant name

**Example CSV**:

```csv
conn_state,orig_ip_bytes,duration_pkts_ratio,orig_pkts_per_sec,orig_bytes_per_pkt,orig_overhead_ratio,duration,orig_pkts,proto_state_interaction,orig_payload,binary_label
2,1200,0.5,10.5,120.0,0.15,5.0,52,4,1020,1
```

> **Note**: Use the dataset in `Dataset/dataset_50k_balanced_malware.csv` as a reference for the correct format.

## API Endpoints

- `GET /` - Home page
- `GET /predict` - Prediction page
- `POST /upload` - Upload & predict CSV
- `GET /health` - Health check

## Development

Debug mode dapat diaktifkan dengan mengubah:

```python
app.run(debug=True)
```

## Notes

- Maximum file size: 16MB
- SHAP calculation uses 200 samples for performance
- Predictions are not saved (stateless)

## Author

Research Team - IoT Botnet DDoS Detection  
2026

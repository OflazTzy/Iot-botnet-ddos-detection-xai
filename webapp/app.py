"""
Flask Web Application untuk DDoS Detection
Mendukung 3 model: Random Forest | XGBoost | Ensemble (RF+XGB)
Upload: CSV dan Excel (.xlsx/.xls)
"""

import sys
import io as _io
sys.stdout = _io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

from flask import Flask, render_template, request, jsonify, send_file
import pandas as pd
import numpy as np
import joblib
import shap
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns
import os
from werkzeug.utils import secure_filename
import io
import base64

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = 'static/uploads'
app.config['MAX_CONTENT_LENGTH'] = 32 * 1024 * 1024  # 32MB
app.config['ALLOWED_EXTENSIONS'] = {'csv', 'xlsx', 'xls'}

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# ── Load 3 model sekaligus ─────────────────────────────────────────────────────

MODEL_INFO = {
    'rf': {
        'label'  : 'Random Forest',
        'path'   : 'models/rf_best.pkl',
        'badge'  : 'RF',
        'color'  : '#2ecc71',
        'desc'   : 'Balanced · K-Fold 5',
        'f1'     : 0.9746,
        'auc'    : 0.9940,
    },
    'xgb': {
        'label'  : 'XGBoost',
        'path'   : 'models/xgb_best.pkl',
        'badge'  : 'XGB',
        'color'  : '#e74c3c',
        'desc'   : 'Balanced · Hypertuning',
        'f1'     : 0.9743,
        'auc'    : 0.9945,
    },
    'ensemble': {
        'label'  : 'Ensemble (RF+XGB)',
        'path'   : 'models/ensemble_best.pkl',
        'badge'  : 'ENS',
        'color'  : '#9b59b6',
        'desc'   : 'Balanced · K-Fold 5',
        'f1'     : 0.9745,
        'auc'    : 0.9940,
    },
}

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

MODELS = {}
for key, info in MODEL_INFO.items():
    try:
        model_abs_path = os.path.join(BASE_DIR, info['path'])
        MODELS[key] = joblib.load(model_abs_path)
        print(f"[OK] {info['label']} loaded from {model_abs_path}")
    except Exception as e:
        print(f"[WARNING] Could not load {info['label']}: {e}")
        MODELS[key] = None

FEATURE_NAMES = [
    'conn_state_encoded', 'orig_ip_bytes', 'duration_pkts_ratio',
    'orig_pkts_per_sec', 'orig_bytes_per_pkt', 'orig_overhead_ratio',
    'duration', 'orig_pkts', 'proto_state_interaction', 'orig_payload',
]

# Backwards compat: expose single `model` variable (RF)
model = MODELS.get('rf')

def get_model(choice):
    m = MODELS.get(choice)
    if m is None:
        m = MODELS.get('rf')   # fallback
    return m

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in app.config['ALLOWED_EXTENSIONS']

def read_uploaded_file(file):
    """Read CSV or Excel file into DataFrame."""
    fname = file.filename.lower()
    if fname.endswith('.csv'):
        return pd.read_csv(file)
    elif fname.endswith(('.xlsx', '.xls')):
        return pd.read_excel(file, engine='openpyxl' if fname.endswith('.xlsx') else 'xlrd')
    return pd.read_csv(file)  # fallback

def validate_dataframe(df):
    expected_features = FEATURE_NAMES
    has_labels   = 'binary_label' in df.columns
    feature_cols = [c for c in df.columns if c not in ['binary_label', 'malware', 'malware_source']]
    missing      = set(expected_features) - set(feature_cols)
    extra        = set(feature_cols) - set(expected_features)
    return {
        'valid'           : len(missing) == 0,
        'has_labels'      : has_labels,
        'num_features'    : len(feature_cols),
        'num_samples'     : len(df),
        'missing_features': list(missing),
        'extra_features'  : list(extra),
    }

def generate_confusion_matrix_plot(y_true, y_pred):
    cm = confusion_matrix(y_true, y_pred)
    plt.figure(figsize=(8, 6))
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues',
                xticklabels=['Benign', 'Malicious'],
                yticklabels=['Benign', 'Malicious'],
                cbar_kws={'label': 'Count'})
    plt.title('Confusion Matrix', fontsize=14, fontweight='bold', pad=15)
    plt.ylabel('Actual', fontweight='bold')
    plt.xlabel('Predicted', fontweight='bold')
    plt.tight_layout()
    buf = io.BytesIO()
    plt.savefig(buf, format='png', dpi=150, bbox_inches='tight')
    buf.seek(0)
    img = base64.b64encode(buf.read()).decode('utf-8')
    plt.close()
    return img

def generate_shap_plot(mdl, X_sample, max_display=10):
    try:
        # Ensemble tidak bisa pakai TreeExplainer langsung — skip SHAP
        if hasattr(mdl, 'estimators_') and not hasattr(mdl, 'feature_importances_'):
            return None, []
        explainer    = shap.TreeExplainer(mdl)
        shap_values  = explainer.shap_values(X_sample)
        if isinstance(shap_values, list):
            shap_values = shap_values[1]
        feat_imp = np.abs(shap_values).mean(axis=0)
        imp_df   = pd.DataFrame({
            'Feature'   : X_sample.columns,
            'Importance': feat_imp,
        }).sort_values('Importance', ascending=False).head(max_display)
        plt.figure(figsize=(10, 6))
        plt.barh(range(len(imp_df)), imp_df['Importance'], color='#00D9FF')
        plt.yticks(range(len(imp_df)), imp_df['Feature'])
        plt.xlabel('SHAP Importance (mean |SHAP value|)', fontweight='bold')
        plt.title(f'Top {max_display} Most Important Features (SHAP)', fontsize=14, fontweight='bold', pad=15)
        plt.gca().invert_yaxis()
        plt.grid(axis='x', alpha=0.3)
        plt.tight_layout()
        buf = io.BytesIO()
        plt.savefig(buf, format='png', dpi=150, bbox_inches='tight')
        buf.seek(0)
        img = base64.b64encode(buf.read()).decode('utf-8')
        plt.close()
        return img, imp_df.to_dict('records')
    except Exception as e:
        print(f"SHAP error: {e}")
        return None, []

# ── ROUTES ────────────────────────────────────────────────────────────────────

@app.route('/')
def home():
    return render_template('home.html')

@app.route('/predict')
def predict_page():
    return render_template('predict.html', model_info=MODEL_INFO)

@app.route('/upload', methods=['POST'])
def upload_file():
    model_choice = request.form.get('model_choice', 'rf')
    mdl          = get_model(model_choice)
    info         = MODEL_INFO.get(model_choice, MODEL_INFO['rf'])

    if mdl is None:
        return jsonify({'error': 'Model not loaded'}), 500

    if 'file' not in request.files:
        return jsonify({'error': 'No file uploaded'}), 400

    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400
    if not allowed_file(file.filename):
        return jsonify({'error': 'Invalid file type. Upload CSV or Excel (.xlsx/.xls).'}), 400

    try:
        df         = read_uploaded_file(file)

        # Backwards compat: rename 'conn_state' → 'conn_state_encoded' jika perlu
        if 'conn_state' in df.columns and 'conn_state_encoded' not in df.columns:
            df = df.rename(columns={'conn_state': 'conn_state_encoded'})

        validation = validate_dataframe(df)

        if not validation['valid']:
            msg = 'Invalid file structure. '
            if validation['missing_features']:
                msg += f"Missing features: {', '.join(validation['missing_features'])}."
            return jsonify({'error': msg}), 400

        drop_c = []
        y_true = None
        if 'binary_label' in df.columns:
            drop_c.append('binary_label')
            y_true = df['binary_label'].values
        for c in ['malware', 'malware_source']:
            if c in df.columns:
                drop_c.append(c)

        X = df.drop(columns=drop_c, errors='ignore')

        # Keep only known features in correct order
        X = X[[c for c in FEATURE_NAMES if c in X.columns]]

        y_pred  = mdl.predict(X)
        y_proba = mdl.predict_proba(X)[:, 1]

        metrics  = {}
        cm_plot  = None
        cm_data  = None

        if y_true is not None:
            metrics = {
                'accuracy' : float(accuracy_score(y_true, y_pred)),
                'precision': float(precision_score(y_true, y_pred, zero_division=0)),
                'recall'   : float(recall_score(y_true, y_pred, zero_division=0)),
                'f1_score' : float(f1_score(y_true, y_pred, zero_division=0)),
            }
            cm_plot = generate_confusion_matrix_plot(y_true, y_pred)
            cm      = confusion_matrix(y_true, y_pred)
            cm_data = {'tn': int(cm[0][0]), 'fp': int(cm[0][1]),
                       'fn': int(cm[1][0]), 'tp': int(cm[1][1])}

        # SHAP (sample 200)
        X_sample = X.sample(n=min(200, len(X)), random_state=42)
        shap_plot, shap_importance = generate_shap_plot(mdl, X_sample)

        sample_predictions = []
        for i in range(min(50, len(df))):
            sample_predictions.append({
                'index'      : i,
                'prediction' : 'DDoS' if y_pred[i] == 1 else 'Benign',
                'probability': float(y_proba[i]),
                'actual'     : ('DDoS' if y_true[i] == 1 else 'Benign')
                                if y_true is not None else 'N/A',
            })

        return jsonify({
            'total_samples'        : int(len(df)),
            'predicted_benign'     : int(np.sum(y_pred == 0)),
            'predicted_ddos'       : int(np.sum(y_pred == 1)),
            'avg_probability'      : float(np.mean(y_proba)),
            'has_labels'           : validation['has_labels'],
            'metrics'              : metrics,
            'confusion_matrix_plot': cm_plot,
            'confusion_matrix_data': cm_data,
            'shap_importance'      : shap_importance,
            'shap_plot'            : shap_plot,
            'sample_predictions'   : sample_predictions,
            'model_used'           : {
                'key'  : model_choice,
                'label': info['label'],
                'badge': info['badge'],
                'color': info['color'],
                'f1'   : info['f1'],
                'auc'  : info['auc'],
            },
        })

    except Exception as e:
        import traceback; traceback.print_exc()
        return jsonify({'error': f'Error processing file: {str(e)}'}), 500

@app.route('/manual')
def manual_input():
    return render_template('manual.html', model_info=MODEL_INFO)

@app.route('/predict_single', methods=['POST'])
def predict_single():
    try:
        data         = request.get_json()
        model_choice = data.get('model_choice', 'rf')
        mdl          = get_model(model_choice)
        info         = MODEL_INFO.get(model_choice, MODEL_INFO['rf'])

        if mdl is None:
            return jsonify({'error': 'Model not loaded'}), 500

        features = {
            'conn_state_encoded'    : float(data.get('conn_state', data.get('conn_state_encoded', 0))),
            'orig_ip_bytes'         : float(data.get('orig_ip_bytes', 0)),
            'duration_pkts_ratio'   : float(data.get('duration_pkts_ratio', 0)),
            'orig_pkts_per_sec'     : float(data.get('orig_pkts_per_sec', 0)),
            'orig_bytes_per_pkt'    : float(data.get('orig_bytes_per_pkt', 0)),
            'orig_overhead_ratio'   : float(data.get('orig_overhead_ratio', 0)),
            'duration'              : float(data.get('duration', 0)),
            'orig_pkts'             : float(data.get('orig_pkts', 0)),
            'proto_state_interaction': float(data.get('proto_state_interaction', 0)),
            'orig_payload'          : float(data.get('orig_payload', 0)),
        }
        X          = pd.DataFrame([features])
        prediction = mdl.predict(X)[0]
        probability= mdl.predict_proba(X)[0]

        # SHAP — skip untuk Ensemble
        feature_contributions = []
        try:
            if not (hasattr(mdl, 'estimators_') and not hasattr(mdl, 'feature_importances_')):
                explainer   = shap.TreeExplainer(mdl)
                shap_values = explainer.shap_values(X)
                if isinstance(shap_values, list):
                    shap_values = shap_values[1]
                shap_instance = shap_values[0]
                for i, (fname, fval) in enumerate(features.items()):
                    feature_contributions.append({
                        'feature'     : fname,
                        'value'       : fval,
                        'shap_value'  : float(shap_instance[i]),
                        'contribution': 'Increases' if shap_instance[i] > 0 else 'Decreases',
                    })
                feature_contributions.sort(key=lambda x: abs(x['shap_value']), reverse=True)
        except Exception as se:
            print(f"SHAP single error: {se}")

        return jsonify({
            'prediction'        : 'DDoS' if prediction == 1 else 'Benign',
            'prediction_class'  : int(prediction),
            'probability_benign': float(probability[0]),
            'probability_ddos'  : float(probability[1]),
            'confidence'        : float(max(probability)),
            'features'          : features,
            'shap_contributions': feature_contributions[:5],
            'model_used'        : {
                'key'  : model_choice,
                'label': info['label'],
                'badge': info['badge'],
                'color': info['color'],
            },
        })

    except Exception as e:
        import traceback; traceback.print_exc()
        return jsonify({'error': f'Prediction error: {str(e)}'}), 500

@app.route('/results')
def results_page():
    return render_template('results.html')

@app.route('/health')
def health():
    return jsonify({
        'status': 'healthy',
        'models': {k: (v is not None) for k, v in MODELS.items()},
    })

@app.route('/model-info')
def model_info_page():
    return render_template('model_info.html', model_info=MODEL_INFO)

if __name__ == '__main__':
    print("=" * 60)
    print("  DDoS Detection Web Application")
    print("=" * 60)
    for k, v in MODELS.items():
        status = "Loaded" if v else "Not Loaded"
        print(f"  {MODEL_INFO[k]['label']:<22}: {status}")
    print("  Starting on http://localhost:5000")
    print("=" * 60)
    app.run(debug=True, host='0.0.0.0', port=5000)

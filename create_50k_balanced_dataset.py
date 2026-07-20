"""
Create 50k Balanced Dataset from Multiple CTU Captures
with Advanced Feature Engineering

Combines CTU-7, 34, 35, 60, and 17 datasets with memory-efficient loading
Features: 10 engineered features optimized for IoT DDoS detection

Author: Optimized for 8GB RAM laptop
"""

import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder
import os
import warnings
warnings.filterwarnings('ignore')

# ============================================================================
# KONFIGURASI
# ============================================================================

DATASET_BASE = "e:/KTI/Modeling 2/Dataset"
OUTPUT_FILE = "e:/KTI/Modeling 2/Dataset/dataset_50k_balanced_malware2.csv"

# CTU Captures to process (5 datasets, CTU-17 pakai safe mode)
CTU_CAPTURES = {
    'CTU-7': 'CTU-IoT-Malware-Capture-7-1/bro/conn.log.labeled',      # Small
    'CTU-34': 'CTU-IoT-Malware-Capture-34-1/bro/conn.log.labeled',   # Small
    'CTU-35': 'CTU-IoT-Malware-Capture-35-1/bro/conn.log.labeled',   # Small
    'CTU-17': 'CTU-IoT-Malware-Capture-17-1/conn.log.labeled',       # LARGE - 8.1 GB (CHUNKED!)
}

# Mapping CTU capture → nama malware (untuk kolom malware_source)
CTU_MALWARE_MAP = {
    'CTU-7':  'Mirai',
    'CTU-34': 'Mirai',
    'CTU-35': 'Mirai',
    'CTU-60': 'Gafgyt',
    'CTU-17': 'Kenjiro',
}

# Sampling configuration
TOTAL_SAMPLES = 50000
SAMPLES_PER_CTU = 10000  # 10k per dataset
BENIGN_RATIO = 0.5  # 50% benign, 50% malicious
RANDOM_SEED = 42

# Zeek conn.log column names
ZEEK_COLUMNS = [
    'ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p',
    'proto', 'service', 'duration', 'orig_bytes', 'resp_bytes', 'conn_state',
    'local_orig', 'local_resp', 'missed_bytes', 'history', 'orig_pkts',
    'orig_ip_bytes', 'resp_pkts', 'resp_ip_bytes', 'label'
]

# ============================================================================
# FEATURE ENGINEERING FUNCTIONS
# ============================================================================

def engineer_features(df):
    """
    Engineer 10 advanced features for IoT DDoS detection
    
    Returns DataFrame with only the 10 engineered features + binary_label
    """
    print("  🔧 Engineering features...")
    
    # Make a copy to avoid warnings
    df = df.copy()
    
    # Replace missing values with 0
    df = df.fillna(0)
    df = df.replace([np.inf, -np.inf], 0)
    
    # Convert to numeric where needed
    numeric_cols = ['duration', 'orig_bytes', 'orig_pkts', 'orig_ip_bytes', 
                    'resp_bytes', 'resp_pkts', 'resp_ip_bytes']
    for col in numeric_cols:
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors='coerce').fillna(0)
    
    # === 1. conn_state (categorical - will be encoded) ===
    if 'conn_state' not in df.columns:
        df['conn_state'] = 'S0'  # Default
    
    # === 2. orig_ip_bytes (raw) ===
    if 'orig_ip_bytes' not in df.columns:
        df['orig_ip_bytes'] = 0
    
    # === 3. duration (raw) ===
    if 'duration' not in df.columns:
        df['duration'] = 0
    
    # === 4. orig_pkts (raw) ===
    if 'orig_pkts' not in df.columns:
        df['orig_pkts'] = 0
    
    # === 5. duration_pkts_ratio (engineered) ===
    total_pkts = df['orig_pkts'] + df.get('resp_pkts', 0)
    df['duration_pkts_ratio'] = np.where(
        total_pkts > 0,
        df['duration'] / total_pkts,
        0
    )
    
    # === 6. orig_pkts_per_sec (engineered) ===
    df['orig_pkts_per_sec'] = np.where(
        df['duration'] > 0,
        df['orig_pkts'] / df['duration'],
        df['orig_pkts']  # If duration is 0, just use packet count
    )
    
    # === 7. orig_bytes_per_pkt (engineered) ===
    df['orig_bytes_per_pkt'] = np.where(
        df['orig_pkts'] > 0,
        df['orig_bytes'] / df['orig_pkts'],
        0
    )
    
    # === 8. orig_overhead_ratio (engineered) ===
    # Ratio of IP bytes to payload bytes
    orig_payload = df['orig_bytes']
    df['orig_overhead_ratio'] = np.where(
        orig_payload > 0,
        (df['orig_ip_bytes'] - orig_payload) / orig_payload,
        0
    )
    
    # === 9. proto (categorical - will be encoded) ===
    if 'proto' not in df.columns:
        df['proto'] = 'tcp'  # Default
    
    # === 10. orig_payload (engineered) ===
    # Actual payload = orig_bytes
    df['orig_payload'] = df['orig_bytes']
    
    # Clean up inf/nan from calculations
    df = df.replace([np.inf, -np.inf], 0)
    df = df.fillna(0)
    
    return df


def encode_categorical_features(df, label_encoders=None):
    """
    Encode categorical features: proto and conn_state
    (Safe encoding with unknown value handling)
    
    Returns DataFrame with encoded features and label_encoders dict
    """
    if label_encoders is None:
        label_encoders = {}
    
    # Encode proto (safer method)
    if 'proto' in df.columns:
        if 'proto' not in label_encoders:
            # First time: fit encoder
            label_encoders['proto'] = LabelEncoder()
            df['proto_encoded'] = label_encoders['proto'].fit_transform(df['proto'].astype(str))
        else:
            # Subsequent times: handle unknown values safely
            proto_values = df['proto'].astype(str).values
            encoded = []
            for val in proto_values:
                try:
                    if val in label_encoders['proto'].classes_:
                        encoded.append(label_encoders['proto'].transform([val])[0])
                    else:
                        encoded.append(-1)  # Unknown value
                except:
                    encoded.append(-1)
            df['proto_encoded'] = encoded
    else:
        df['proto_encoded'] = 0
    
    # Encode conn_state (safer method)
    if 'conn_state' in df.columns:
        if 'conn_state' not in label_encoders:
            # First time: fit encoder
            label_encoders['conn_state'] = LabelEncoder()
            df['conn_state_encoded'] = label_encoders['conn_state'].fit_transform(df['conn_state'].astype(str))
        else:
            # Subsequent times: handle unknown values safely
            state_values = df['conn_state'].astype(str).values
            encoded = []
            for val in state_values:
                try:
                    if val in label_encoders['conn_state'].classes_:
                        encoded.append(label_encoders['conn_state'].transform([val])[0])
                    else:
                        encoded.append(-1)  # Unknown value
                except:
                    encoded.append(-1)
            df['conn_state_encoded'] = encoded
    else:
        df['conn_state_encoded'] = 0
    
    # Create proto_state_interaction (proto × conn_state)
    df['proto_state_interaction'] = df.get('proto_encoded', 0) * df.get('conn_state_encoded', 0)
    
    return df, label_encoders


def map_to_binary_label(label_value):
    """Map CTU label to binary (0=Benign, 1=Malicious)"""
    if pd.isna(label_value):
        return 0
    
    label_str = str(label_value).strip()
    
    if 'Benign' in label_str or label_str == '' or label_str == '-':
        return 0
    else:
        return 1  # Any malicious activity


def select_final_features(df):
    """
    Select final 10 features + binary_label + malware_source
    """
    final_cols = [
        'conn_state_encoded',      # 1. conn_state (encoded)
        'orig_ip_bytes',           # 2. orig_ip_bytes
        'duration_pkts_ratio',     # 3. duration_pkts_ratio
        'orig_pkts_per_sec',       # 4. orig_pkts_per_sec
        'orig_bytes_per_pkt',      # 5. orig_bytes_per_pkt
        'orig_overhead_ratio',     # 6. orig_overhead_ratio
        'duration',                # 7. duration
        'orig_pkts',               # 8. orig_pkts
        'proto_state_interaction', # 9. proto_state_interaction
        'orig_payload',            # 10. orig_payload
        'binary_label',            # 11. label
        'malware_source',          # 12. nama malware / sumber
    ]
    
    # Ensure all columns exist
    for col in final_cols:
        if col not in df.columns:
            df[col] = 'Unknown' if col == 'malware_source' else 0
    
    return df[final_cols]


# ============================================================================
# DATASET LOADING FUNCTIONS
# ============================================================================

def load_ctu_normal(filepath, sample_size, label_encoders, ctu_name='Unknown'):
    """
    Load CTU dataset normally (for smaller files)
    """
    print(f"    Reading file...")
    
    df = pd.read_csv(
        filepath,
        sep='\t',
        comment='#',
        header=None,
        names=ZEEK_COLUMNS,
        low_memory=False,
        na_values=['-', '']
    )
    
    print(f"    Loaded {len(df):,} rows")
    
    # Add binary label
    df['binary_label'] = df['label'].apply(map_to_binary_label)
    
    # Add malware_source: 'Benign' untuk traffic normal, nama malware untuk traffic berbahaya
    malware_name = CTU_MALWARE_MAP.get(ctu_name, 'Unknown')
    df['malware_source'] = df['binary_label'].apply(
        lambda x: 'Benign' if x == 0 else f'{malware_name} ({ctu_name})'
    )
    
    # Engineer features
    df = engineer_features(df)
    
    # Encode categorical
    df, label_encoders = encode_categorical_features(df, label_encoders)
    
    # Select final features
    df = select_final_features(df)
    
    # Balanced sampling
    benign_count = int(sample_size * BENIGN_RATIO)
    malicious_count = sample_size - benign_count
    
    benign_df = df[df['binary_label'] == 0]
    malicious_df = df[df['binary_label'] == 1]
    
    # Sample
    if len(benign_df) >= benign_count:
        benign_sample = benign_df.sample(n=benign_count, random_state=RANDOM_SEED)
    else:
        benign_sample = benign_df
    
    if len(malicious_df) >= malicious_count:
        malicious_sample = malicious_df.sample(n=malicious_count, random_state=RANDOM_SEED)
    else:
        malicious_sample = malicious_df
    
    result = pd.concat([benign_sample, malicious_sample], ignore_index=True)
    result = result.sample(frac=1, random_state=RANDOM_SEED).reset_index(drop=True)
    
    print(f"    Sampled {len(result):,} rows (Benign: {len(benign_sample):,}, Malicious: {len(malicious_sample):,})")
    
    return result, label_encoders


def load_ctu_chunked(filepath, sample_size, label_encoders, chunk_size=50000, ctu_name='Unknown'):
    """
    Load CTU dataset with chunked reading (for CTU-17 large file)
    """
    print(f"    Using CHUNKED reading (chunk size: {chunk_size:,})...")
    
    benign_samples = []
    malicious_samples = []
    
    benign_count_target = int(sample_size * BENIGN_RATIO)
    malicious_count_target = sample_size - benign_count_target
    
    benign_collected = 0
    malicious_collected = 0
    
    chunk_num = 0
    
    try:
        for chunk in pd.read_csv(
            filepath,
            sep='\t',
            comment='#',
            header=None,
            names=ZEEK_COLUMNS,
            chunksize=chunk_size,
            low_memory=False,
            na_values=['-', '']
        ):
            chunk_num += 1
            
            # Add binary label
            chunk['binary_label'] = chunk['label'].apply(map_to_binary_label)
            
            # Add malware_source
            malware_name = CTU_MALWARE_MAP.get(ctu_name, 'Unknown')
            chunk['malware_source'] = chunk['binary_label'].apply(
                lambda x: 'Benign' if x == 0 else f'{malware_name} ({ctu_name})'
            )
            
            # Engineer features
            chunk = engineer_features(chunk)
            
            # Encode categorical
            chunk, label_encoders = encode_categorical_features(chunk, label_encoders)
            
            # Select final features
            chunk = select_final_features(chunk)
            
            # Split benign/malicious
            benign_chunk = chunk[chunk['binary_label'] == 0]
            malicious_chunk = chunk[chunk['binary_label'] == 1]
            
            # Collect benign samples
            if benign_collected < benign_count_target and len(benign_chunk) > 0:
                needed = benign_count_target - benign_collected
                if len(benign_chunk) >= needed:
                    sample = benign_chunk.sample(n=needed, random_state=RANDOM_SEED + chunk_num)
                else:
                    sample = benign_chunk
                
                benign_samples.append(sample)
                benign_collected += len(sample)
            
            # Collect malicious samples
            if malicious_collected < malicious_count_target and len(malicious_chunk) > 0:
                needed = malicious_count_target - malicious_collected
                if len(malicious_chunk) >= needed:
                    sample = malicious_chunk.sample(n=needed, random_state=RANDOM_SEED + chunk_num)
                else:
                    sample = malicious_chunk
                
                malicious_samples.append(sample)
                malicious_collected += len(sample)
            
            print(f"      Chunk {chunk_num}: Benign {benign_collected}/{benign_count_target} | Malicious {malicious_collected}/{malicious_count_target}", end='\r')
            
            # Stop if targets met
            if benign_collected >= benign_count_target and malicious_collected >= malicious_count_target:
                print("\n      ✓ Target reached!")
                break
    
    except Exception as e:
        print(f"\n      ⚠ Error: {e}")
    
    # Combine
    all_samples = []
    if benign_samples:
        all_samples.append(pd.concat(benign_samples, ignore_index=True))
    if malicious_samples:
        all_samples.append(pd.concat(malicious_samples, ignore_index=True))
    
    if all_samples:
        result = pd.concat(all_samples, ignore_index=True)
        result = result.sample(frac=1, random_state=RANDOM_SEED).reset_index(drop=True)
        print(f"    Sampled {len(result):,} rows (Benign: {benign_collected:,}, Malicious: {malicious_collected:,})")
        return result, label_encoders
    else:
        return pd.DataFrame(), label_encoders


# ============================================================================
# MAIN EXECUTION
# ============================================================================

def main():
    print("="*70)
    print("CREATE 50K BALANCED DATASET FROM MULTIPLE CTU CAPTURES")
    print("="*70)
    print(f"\nTarget: {TOTAL_SAMPLES:,} samples ({BENIGN_RATIO*100:.0f}% Benign, {(1-BENIGN_RATIO)*100:.0f}% Malicious)")
    print(f"Samples per capture: {SAMPLES_PER_CTU:,}")
    print(f"Output: {OUTPUT_FILE}")
    print("="*70)
    
    all_datasets = []
    label_encoders = {}
    
    for ctu_name, ctu_file in CTU_CAPTURES.items():
        filepath = os.path.join(DATASET_BASE,ctu_file)
        
        print(f"\n📂 Processing {ctu_name}...")
        print(f"   File: {ctu_file}")
        
        if not os.path.exists(filepath):
            print(f"   ⚠ File not found, skipping...")
            continue
        
        # Check file size
        file_size_mb = os.path.getsize(filepath) / (1024**2)
        print(f"   Size: {file_size_mb:.1f} MB")
        
        # Use chunked reading ONLY for CTU-17 (extremely large file)
        if ctu_name == 'CTU-17':
            print(f"   ⚡ Using SAFE MODE (chunked reading) for CTU-17")
            df_sample, label_encoders = load_ctu_chunked(filepath, SAMPLES_PER_CTU, label_encoders, ctu_name=ctu_name)
        else:
            print(f"   ⚡ Using NORMAL LOAD (faster)")
            df_sample, label_encoders = load_ctu_normal(filepath, SAMPLES_PER_CTU, label_encoders, ctu_name=ctu_name)
        
        if len(df_sample) > 0:
            all_datasets.append(df_sample)
            print(f"   ✓ Added {len(df_sample):,} samples")
    
    # Combine all datasets
    print("\n" + "="*70)
    print("🔧 COMBINING ALL DATASETS...")
    print("="*70)
    
    if len(all_datasets) == 0:
        print("❌ No data collected!")
        return
    
    df_final = pd.concat(all_datasets, ignore_index=True)
    df_final = df_final.sample(frac=1, random_state=RANDOM_SEED).reset_index(drop=True)
    
    # ── TOP-UP PHASE ──────────────────────────────────────────────────────────
    # Beberapa CTU (misal CTU-34, CTU-60) kekurangan data benign sehingga
    # total bisa < 50k. Kita ambil kekurangannya dari CTU-7 (data sangat besar).
    if len(df_final) < TOTAL_SAMPLES:
        shortfall = TOTAL_SAMPLES - len(df_final)
        TOPUP_CTU   = 'CTU-7'
        TOPUP_FILE  = CTU_CAPTURES[TOPUP_CTU]
        topup_path  = os.path.join(DATASET_BASE, TOPUP_FILE)

        print(f"\n⚠️  Total saat ini: {len(df_final):,} (kurang {shortfall:,} dari target {TOTAL_SAMPLES:,})")
        print(f"🔄 TOP-UP: Mengambil {shortfall:,} sampel tambahan dari {TOPUP_CTU}...")

        if os.path.exists(topup_path):
            # Hitung berapa benign & malicious yang dibutuhkan sesuai rasio
            extra_benign    = int(shortfall * BENIGN_RATIO)
            extra_malicious = shortfall - extra_benign

            # Hindari duplikat: exclude uid yang sudah ada (tidak tersedia di
            # data ini, jadi cukup ambil lebih banyak lalu drop duplikat index)
            df_topup_raw, label_encoders = load_ctu_normal(
                topup_path,
                shortfall * 3,          # minta 3× untuk antisipasi duplikat
                label_encoders,
                ctu_name=TOPUP_CTU
            )

            # Ambil yang benar-benar dibutuhkan sesuai rasio
            benign_pool    = df_topup_raw[df_topup_raw['binary_label'] == 0]
            malicious_pool = df_topup_raw[df_topup_raw['binary_label'] == 1]

            extra_b = benign_pool.sample(
                n=min(extra_benign, len(benign_pool)), random_state=RANDOM_SEED + 99)
            extra_m = malicious_pool.sample(
                n=min(extra_malicious, len(malicious_pool)), random_state=RANDOM_SEED + 99)

            df_topup = pd.concat([extra_b, extra_m], ignore_index=True)
            df_final = pd.concat([df_final, df_topup], ignore_index=True)
            df_final = df_final.sample(frac=1, random_state=RANDOM_SEED).reset_index(drop=True)

            print(f"✅ Top-up selesai! Ditambahkan {len(df_topup):,} sampel dari {TOPUP_CTU}")
        else:
            print(f"⚠️  File top-up tidak ditemukan: {topup_path}")
            print(f"   Dataset akan disimpan dengan {len(df_final):,} sampel.")
    # ─────────────────────────────────────────────────────────────────────────
    
    print(f"\nTotal rows: {len(df_final):,}")
    print(f"Total features: {len(df_final.columns)}")
    
    print("\n📊 Distribusi binary_label:")
    label_dist = df_final['binary_label'].value_counts().sort_index()
    for label, count in label_dist.items():
        label_name = "Benign" if label == 0 else "Malicious"
        percentage = (count / len(df_final)) * 100
        print(f"  {label} ({label_name:9s}): {count:6,} ({percentage:5.2f}%)")
    
    print("\n🦠 Distribusi malware_source:")
    source_dist = df_final['malware_source'].value_counts()
    for source, count in source_dist.items():
        percentage = (count / len(df_final)) * 100
        print(f"  {source:<30s}: {count:6,} ({percentage:5.2f}%)")
    
    print(f"\n📋 Final Features:")
    for i, col in enumerate(df_final.columns, 1):
        print(f"  {i:2d}. {col}")
    
    # Save
    print(f"\n💾 Saving to: {OUTPUT_FILE}")
    df_final.to_csv(OUTPUT_FILE, index=False)
    
    file_size = os.path.getsize(OUTPUT_FILE) / (1024**2)
    print(f"✅ File saved! Size: {file_size:.2f} MB")
    
    # Save encoders
    import joblib
    encoder_file = OUTPUT_FILE.replace('.csv', '_encoders.pkl')
    joblib.dump(label_encoders, encoder_file)
    print(f"✅ Label encoders saved: {encoder_file}")
    
    print("\n" + "="*70)
    print("🎉 DATASET CREATION COMPLETE!")
    print("="*70)
    print(f"\nDataset siap digunakan dengan Rf_model.py:")
    print(f"  python Rf_model.py")


if __name__ == "__main__":
    main()

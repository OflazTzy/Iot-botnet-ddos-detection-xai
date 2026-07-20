# 🛡️ DDoS Detection & Explainable AI (XAI) on IoT Botnet Dataset

Proyek ini merupakan sistem deteksi serangan DDoS pada jaringan IoT Botnet yang dibangun menggunakan algoritma Machine Learning terpopuler (Random Forest, XGBoost, dan Ensemble) serta menggunakan pendekatan Explainable AI (XAI) berbasis SHAP (SHapley Additive exPlanations) untuk memberikan interpretabilitas keputusan model AI.

Proyek ini dikembangkan untuk mendeteksi ancaman botnet IoT berdasarkan pola aliran lalu lintas jaringan (*network flows*).

---

## 💾 Sumber Dataset (Dataset Source)

Dataset yang digunakan untuk pelatihan dan evaluasi model AI dalam penelitian ini bersumber dari dataset publik **IoT-23** yang dirilis oleh Stratosphere IPS:
🔗 [IoT-23 Dataset - Stratosphere IPS](https://www.stratosphereips.org/datasets-iot23)

Secara spesifik, sampel data latih diekstrak dari skenario botnet malware berikut:
* **CTU-17** (CTU-IoT-1-1): Menganalisis aktivitas malware **Kenjiro** (botnet IoT pada Linux).
* **CTU-7** (CTU-IoT-2-1): Menganalisis lalu lintas botnet **Linux.Mirai** (serangan DDoS flooding).
* **CTU-34** (CTU-IoT-34-1): Menganalisis lalu lintas botnet **Mirai** (pencarian celah keamanan dan pemindaian port).
* **CTU-35** (CTU-IoT-35-1): Menganalisis lalu lintas botnet **Mirai** (aktivitas DDoS banjir paket data).

Kombinasi skenario tersebut digunakan untuk membangun representasi lalu lintas data serangan yang bervariasi agar model memiliki kemampuan generalisasi yang tinggi.

---

## 🚀 Fitur Utama Aplikasi Web
* **Analisis Multi-Model**: Mendukung pemilihan 3 model AI: Random Forest, XGBoost, dan Ensemble (RF+XGB).
* **Prediksi Batch (Upload File)**: Mendukung analisis file jaringan dalam jumlah besar (CSV/Excel) dengan visualisasi hasil instan.
* **Prediksi Mandiri (Input Manual)**: Memungkinkan simulasi dan analisis lalu lintas jaringan per baris secara real-time.
* **Interpretabilitas SHAP**: Memberikan visualisasi faktor-faktor fitur jaringan yang paling dominan mempengaruhi keputusan AI (secara global maupun per data koneksi).
* **Confusion Matrix & Evaluasi Akurasi**: Menghitung Akurasi, Presisi, Recall, F1-Score, dan diagram Confusion Matrix interaktif secara real-time apabila data uji memiliki kolom label target (`binary_label`).

---

## 📁 Struktur Folder Proyek

```
Modeling 2/
├── create_50k_balanced_dataset.py  # Script untuk preprocessing & penyeimbangan dataset
├── comparison_full_shap_asli.ipynb # Jupyter Notebook untuk pelatihan model, tuning, & analisis SHAP
├── webapp/                         # Aplikasi Web Flask (Dashboard Deteksi)
│   ├── app.py                      # Backend utama Flask
│   ├── requirements.txt            # Library python yang dibutuhkan
│   ├── models/                     # Tempat penyimpanan model AI terbaik (.pkl)
│   │   ├── rf_best.pkl
│   │   ├── xgb_best.pkl
│   │   └── ensemble_best.pkl
│   ├── templates/                  # Frontend HTML5 (Dashboard & Visualisasi)
│   │   ├── base.html
│   │   ├── home.html
│   │   ├── predict.html            # Halaman deteksi batch (upload)
│   │   ├── manual.html             # Halaman deteksi single (input manual)
│   │   └── model_info.html         # Halaman informasi model
│   └── sample_10.csv               # File sampel uji 10 baris (tanpa label)
└── Dataset/                        # Folder penyimpanan dataset (sumber data)
    ├── CTU-7/                      # Malware Linux.Mirai (DDoS Flooding)
    ├── CTU-17/                     # Malware Kenjiro (Linux Botnet)
    ├── CTU-34/                     # Malware Mirai (Scanning & Port Search)
    ├── CTU-35/                     # Malware Mirai (DDoS Flooding)
    └── dataset_50k_balanced_malware2.csv # Dataset latih utama hasil penggabungan 50k 
```

---

## 🔄 Alur Pipeline Penelitian & Reproduksi Proyek

Untuk mereproduksi seluruh hasil penelitian dari awal hingga aplikasi web siap digunakan, ikuti alur pipeline berikut:

### Langkah 1: Unduh Dataset Asli & Pembuatan Dataset Seimbang 50k (`create_50k_balanced_dataset.py`)
1. **Unduh Dataset Asli (IoT-23)**:
   Unduh berkas skenario malware dari [Stratosphere IPS IoT-23 Dataset](https://www.stratosphereips.org/datasets-iot23):
   * **CTU-17** (CTU-IoT-1-1)
   * **CTU-7** (CTU-IoT-2-1)
   * **CTU-34** (CTU-IoT-34-1)
   * **CTU-35** (CTU-IoT-35-1)
2. **Tempatkan Berkas pada Folder `Dataset/`**:
   Ekstrak dan tempatkan folder log mentah hasil unduhan (`conn.log.labeled`) ke dalam direktori **`Dataset/`** pada proyek Anda.
3. **Jalankan Preprocessing & Feature Engineering**:
   Jalankan script Python berikut di terminal untuk pra-pemrosesan data, penyaringan anomali, rekayasa fitur (*feature engineering*), serta penyeimbangan data 50,000 baris:
   ```bash
   python create_50k_balanced_dataset.py
   ```
* Output akhir dari langkah ini adalah berkas **`Dataset/dataset_50k_balanced_malware2.csv`** yang siap digunakan untuk pelatihan model AI.

### Langkah 2: Pelatihan Model & Analisis SHAP (`comparison_full_shap_asli.ipynb`)
Tahap selanjutnya adalah melakukan eksperimen pemodelan Machine Learning, tuning hyperparameter, evaluasi metrik performa komparatif, serta analisis XAI (SHAP):
* Buka Jupyter Notebook **`comparison_full_shap_asli.ipynb`** menggunakan Jupyter Lab, VS Code, atau Google Colab.
* Jalankan seluruh *cells* secara berurutan. Notebook ini akan otomatis:
  1. Memuat file data `Dataset/dataset_50k_balanced_malware2.csv`.
  2. Melatih model **Random Forest**, **XGBoost**, dan **Ensemble RF+XGB**.
  3. Melakukan *hyperparameter tuning* (seperti Grid Search atau Random Search).
  4. Melakukan ekspor/penyimpanan otomatis model-model terbaik (`rf_best.pkl`, `xgb_best.pkl`, dan `ensemble_best.pkl`) langsung ke direktori **`webapp/models/`**.
  5. Menghasilkan visualisasi grafik kontribusi nilai SHAP.

### Langkah 3: Deploy Dashboard Web & Instalasi Requirements
Setelah file model tersimpan di folder `webapp/models/`, ikuti langkah di bawah untuk menyusun *virtual environment*, menginstal persyaratan pustaka (*requirements*), dan menyalakan aplikasi web.

---

## 🛠️ Instalasi & Setup Langkah demi Langkah

Pastikan perangkat Anda sudah terinstal **Python 3.8 - 3.11**. Ikuti langkah berikut untuk menjalankan sistem secara lokal:

### 1. Buat Virtual Environment
Buka terminal/Command Prompt di direktori root proyek, lalu jalankan perintah:
```bash
python -m venv webapp/venv
```

### 2. Aktifkan Virtual Environment
* **Windows (PowerShell/CMD)**:
  ```powershell
  webapp\venv\Scripts\activate
  ```
* **macOS/Linux**:
  ```bash
  source webapp/venv/bin/activate
  ```

### 3. Instal Dependensi Library
Instal semua pustaka pihak ketiga yang dibutuhkan oleh model AI dan web app:
```bash
pip install -r webapp/requirements.txt
```

---

## 🖥️ Cara Menjalankan Aplikasi Web

Setelah instalasi berhasil dan Virtual Environment aktif:

1. Masuk ke direktori webapp:
   ```bash
   cd webapp
   ```
2. Jalankan aplikasi Flask:
   ```bash
   python app.py
   ```
3. Akses dashboard melalui browser Anda pada alamat:
   ```
   http://localhost:5000
   ```

---

## 📊 Format Input Kolom Dataset (CSV / Excel)

Untuk melakukan prediksi batch menggunakan menu **Upload File**, file CSV atau Excel Anda harus memiliki **10 kolom fitur utama** berikut (urutan tidak wajib, namun nama kolom harus persis sama):

| Nama Fitur | Tipe Data | Deskripsi |
| :--- | :--- | :--- |
| `conn_state_encoded` | Integer | Representasi numerik status koneksi TCP/UDP (misal: S0, SF, REJ). |
| `orig_ip_bytes` | Float | Jumlah total byte pada lapisan IP yang dikirim oleh pengirim asal. |
| `duration_pkts_ratio` | Float | Rasio durasi koneksi terhadap total paket yang dikirim (`duration / total_pkts`). |
| `orig_pkts_per_sec` | Float | Kecepatan transmisi paket oleh pengirim asal per detik. |
| `orig_bytes_per_pkt` | Float | Rata-rata ukuran byte per paket yang dikirim oleh pengirim asal. |
| `orig_overhead_ratio` | Float | Rasio ukuran header overhead terhadap payload (`(ip_bytes - payload) / payload`). |
| `duration` | Float | Durasi total koneksi aktif dalam satuan detik. |
| `orig_pkts` | Integer | Total jumlah paket yang ditransmisikan oleh pengirim asal. |
| `proto_state_interaction`| Float | Nilai hasil kali antara jenis protokol (TCP/UDP) dan status koneksi. |
| `orig_payload` | Float | Total ukuran data payload aktual (tanpa header) yang dikirim. |

### 💡 Kolom Tambahan (Opsional)
* **`binary_label`**: Nilai biner (`0` untuk Normal, `1` untuk DDoS). Jika kolom ini ada dalam file Anda, sistem akan secara otomatis menampilkan akurasi prediksi, precision, recall, f1-score, serta tabel Confusion Matrix untuk memvalidasi performa model AI.

---

## 🧪 Berkas Sampel Pengujian (`sample_10.csv`)
Telah disediakan berkas uji coba **`sample_10.csv`** yang diekstrak dan disesuaikan untuk memvalidasi performa deteksi:
* **Data 1 - 5**: Kategori lalu lintas **Normal** (terdeteksi benar dengan keyakinan tinggi).
* **Data 6 - 8**: Kategori serangan **DDoS** (terdeteksi benar dengan keyakinan tinggi).
* **Data 9 - 10**: Kategori serangan **DDoS** namun sengaja diatur pada batas ambang keputusan (*borderline*) sehingga terdeteksi salah sebagai **Normal** dengan tingkat keyakinan yang tipis di rentang **50%-an** (`52.5%` & `52.6%`). Skenario ini sangat berguna untuk mendemonstrasikan kerentanan model pada serangan siber yang tersembunyi (*stealthy*).

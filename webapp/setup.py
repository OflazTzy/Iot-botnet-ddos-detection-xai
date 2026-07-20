# Setup Script untuk Web Application
# Jalankan script ini untuk setup folder dan copy model

import os
import shutil

print("="*60)
print("Setup DDoS Detection Web Application")
print("="*60)

# Create directories
webapp_dir = os.path.dirname(os.path.abspath(__file__))
models_dir = os.path.join(webapp_dir, 'models')
uploads_dir = os.path.join(webapp_dir, 'static', 'uploads')

print("\nCreating directories...")
os.makedirs(models_dir, exist_ok=True)
print(f"   Created: {models_dir}")

os.makedirs(uploads_dir, exist_ok=True)
print(f"   Created: {uploads_dir}")

# Copy model file
source_model = os.path.join(webapp_dir, '..', 'results', 'randomforest_model.pkl')
dest_model = os.path.join(models_dir, 'randomforest_model.pkl')

print("\nCopying model file...")
if os.path.exists(source_model):
    shutil.copy2(source_model, dest_model)
    print(f"   Copied: {source_model}")
    print(f"   To: {dest_model}")
    
    # Verify file
    if os.path.exists(dest_model):
        file_size = os.path.getsize(dest_model)
        print(f"   Model file verified ({file_size:,} bytes)")
    else:
        print(f"   Error: Model file not found after copy!")
else:
    print(f"   Error: Source model file not found!")
    print(f"   Looking for: {source_model}")

print("\n" + "="*60)
print("Setup complete!")
print("="*60)
print("\nNext steps:")
print("1. Install dependencies:")
print("   pip install -r requirements.txt")
print("\n2. Run the application:")
print("   python app.py")
print("\n3. Open browser:")
print("   http://localhost:5000")
print("="*60)

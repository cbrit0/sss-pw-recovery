from flask import Blueprint, send_file, jsonify, session
from utils.package_builder import PackageBuilder
import pickle
import json
import io
import zipfile
from datetime import datetime

download_bp = Blueprint('download', __name__)

@download_bp.route('/contact-package/<int:contact_index>')
def download_contact_package(contact_index):
    if 'temp_packages' not in session:
        return jsonify({'error': 'There are no packages'}), 400
    
    temp_packages = session['temp_packages']
    
    if contact_index < 0 or contact_index >= len(temp_packages):
        return jsonify({'error': 'Invalid index'}), 400
    
    package = temp_packages[contact_index]
    json_data = json.dumps(package, indent=2, ensure_ascii=False)
    file_content = io.BytesIO(json_data.encode('utf-8'))
    file_content.seek(0)
    
    filename = f"contact_{package['contact_info']['name'].replace(' ', '_')}_share_{contact_index + 1}.json"
    
    return send_file(file_content, mimetype='application/json',
                    as_attachment=True, download_name=filename)

@download_bp.route('/all-packages')
def download_all_packages():
    if 'temp_packages' not in session or 'system' not in session:
        return jsonify({'error': 'System has not been set'}), 400
    
    temp_packages = session['temp_packages']
    threshold = session['threshold']
    
    zip_buffer = io.BytesIO()
    
    with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zip_file:        
        for idx, package in enumerate(temp_packages):
            json_data = json.dumps(package, indent=2, ensure_ascii=False)
            filename = f"contact_{package['contact_info']['name'].replace(' ', '_')}_share_{idx + 1}.json"
            zip_file.writestr(filename, json_data)
    
    zip_buffer.seek(0)

    if 'system' in session:
        system = pickle.loads(session['system'])
        system.clear_temporary_data()
        session['system'] = pickle.dumps(system)

    if 'temp_packages' in session:
        del session['temp_packages']

    return send_file(zip_buffer, mimetype='application/zip',
                    as_attachment=True,
                    download_name=f'packages_{datetime.now().strftime("%Y%m%d_%H%M%S")}.zip')

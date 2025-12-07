from flask import Blueprint, render_template, request, session, redirect, url_for, flash
import pickle
import json

recovery_bp = Blueprint('recovery', __name__)

@recovery_bp.route('/', methods=['GET', 'POST'])
def recover():
    if 'system' not in session:
        flash('You must set up the system first', 'error')
        return redirect(url_for('setup.configure'))
    
    system = pickle.loads(session['system'])
    threshold = session['threshold']
    
    if request.method == 'POST':
        uploaded_files = request.files.getlist('contact_packages')
        
        if not uploaded_files or uploaded_files[0].filename == '':
            flash('You must upload files', 'error')
            return redirect(url_for('recovery.recover'))
        
        try:
            contact_packages = []
            for file in uploaded_files:
                if file.filename.endswith('.json'):
                    content = file.read().decode('utf-8')
                    package = json.loads(content)
                    contact_packages.append(package)
            
            if len(contact_packages) < threshold:
                flash(f'At least {threshold} packages are needed', 'error')
                return redirect(url_for('recovery.recover'))
            
            recovered_secret = system.recover_from_uploaded_packages(contact_packages)
            session['system'] = pickle.dumps(system)
            
            return render_template('recovery.html',
                                 threshold=threshold,
                                 recovered=True,
                                 recovered_secret=recovered_secret,
                                 selected_count=len(contact_packages),
                                 session_id=system.session_id)
        except Exception as e:
            flash(f'Error: {str(e)}', 'error')
            return redirect(url_for('recovery.recover'))
    
    return render_template('recovery.html', threshold=threshold, recovered=False)

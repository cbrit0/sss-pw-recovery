from flask import Blueprint, render_template, request, session, redirect, url_for, flash
from models.recovery_system import RecoverySystem
import pickle

setup_bp = Blueprint('setup', __name__)

@setup_bp.route('/', methods=['GET', 'POST'])
def configure():
    if request.method == 'POST':
        master_secret = request.form.get('master_secret')
        threshold = int(request.form.get('threshold'))
        contact_count = int(request.form.get('contact_count'))
        
        contacts = []
        for i in range(contact_count):
            name = request.form.get(f'contact_name_{i}')
            email = request.form.get(f'contact_email_{i}')
            if name and email:
                contacts.append({'name': name, 'email': email})
        
        try:
            system = RecoverySystem()
            system.setup(contacts, threshold)
            contact_packages = system.create_shares(master_secret)
            
            session['system'] = pickle.dumps(system)
            session['threshold'] = threshold
            session['contacts'] = contacts
            session['temp_packages'] = contact_packages
            
            storage_info = system.get_server_storage_info()
            flash(
                f'System set. {len(contact_packages)} packages ready. '
                f'Server: {storage_info["commitments_count"]} commitments.',
                'success'
            )
            return redirect(url_for('setup.shares'))
        except ValueError as e:
            flash(str(e), 'error')
            return redirect(url_for('setup.configure'))
    
    return render_template('setup.html')

@setup_bp.route('/shares')
def shares():
    if 'system' not in session:
        flash('You must set up the system first', 'error')
        return redirect(url_for('setup.configure'))
    
    system = pickle.loads(session['system'])
    contact_metadata = system.get_contact_metadata()
    storage_info = system.get_server_storage_info()
    temp_packages = session.get('temp_packages', [])
    
    return render_template('shares.html', 
                         shares=temp_packages,
                         contact_metadata=contact_metadata,
                         storage_info=storage_info,
                         threshold=session['threshold'],
                         total=len(contact_metadata))

@setup_bp.route('/clear-temporary-data')
def clear_temporary_data():
    if 'system' not in session:
        flash('System is empty', 'error')
        return redirect(url_for('index'))
    
    system = pickle.loads(session['system'])
    system.clear_temporary_data()
    session['system'] = pickle.dumps(system)
    
    if 'temp_packages' in session:
        del session['temp_packages']
    
    flash('Temp data deleted.', 'info')
    return redirect(url_for('setup.shares'))

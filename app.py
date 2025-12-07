from flask import Flask, render_template, session, redirect, url_for
from flask_session import Session
import os
from routes import setup_bp, recovery_bp, download_bp, analysis_bp

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', os.urandom(24))
app.config['SESSION_TYPE'] = 'filesystem'
Session(app)

app.register_blueprint(setup_bp, url_prefix='/setup')
app.register_blueprint(recovery_bp, url_prefix='/recovery')
app.register_blueprint(download_bp, url_prefix='/download')
app.register_blueprint(analysis_bp, url_prefix='/analysis')

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/reset')
def reset():
    session.clear()
    return redirect(url_for('index'))

if __name__ == '__main__':
    app.run(debug=True, port=5000)
    
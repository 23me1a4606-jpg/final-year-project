import os
from flask import Flask
from flask_login import LoginManager, current_user
from config import Config
from database import db
from models import User, Alert
from routes.auth import auth_bp
from routes.pages import pages_bp
from routes.api import api_bp
from services.seeder import seed_initial_data


def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)

    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    os.makedirs(app.config["REPORTS_FOLDER"], exist_ok=True)
    os.makedirs(app.config["ML_MODELS_FOLDER"], exist_ok=True)

    db.init_app(app)

    login_manager = LoginManager()
    login_manager.login_view = "auth.login"
    login_manager.login_message_category = "warning"
    login_manager.init_app(app)

    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(User, int(user_id))

    app.register_blueprint(auth_bp)
    app.register_blueprint(pages_bp)
    app.register_blueprint(api_bp)

    @app.context_processor
    def inject_global_vars():
        unread_alerts = 0
        if current_user.is_authenticated:
            unread_alerts = Alert.query.filter_by(is_read=False).count()
        return {"unread_alerts_count": unread_alerts}

    with app.app_context():
        db.create_all()
        seed_initial_data()

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=True)

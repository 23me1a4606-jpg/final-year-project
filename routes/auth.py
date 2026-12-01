import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps
from flask import Blueprint, render_template, redirect, url_for, request, flash, abort
from flask_login import login_user, logout_user, login_required, current_user
from database import db
from models import User

auth_bp = Blueprint("auth", __name__)


def role_required(*roles):
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated:
                return redirect(url_for("auth.login"))
            if current_user.role not in roles:
                abort(403)
            return f(*args, **kwargs)
        return wrapped
    return decorator


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("pages.dashboard"))

    if request.method == "POST":
        identifier = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = User.query.filter(
            (User.username == identifier) | (User.email == identifier)
        ).first()

        if user and user.check_password(password):
            user.last_login = datetime.now(timezone.utc).replace(tzinfo=None)
            db.session.commit()
            login_user(user, remember=bool(request.form.get("remember")))
            next_page = request.args.get("next")
            return redirect(next_page or url_for("pages.dashboard"))
        flash("Invalid username/email or password.", "danger")

    return render_template("login.html")


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("pages.dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        full_name = request.form.get("full_name", "").strip()
        organization = request.form.get("organization", "RansomFed SOC").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        role = request.form.get("role", "analyst")
        if role not in ("analyst", "viewer"):
            role = "analyst"

        if not username or not email or not password:
            flash("All required fields must be filled.", "danger")
        elif password != confirm:
            flash("Passwords do not match.", "danger")
        elif len(password) < 6:
            flash("Password must be at least 6 characters.", "danger")
        elif User.query.filter((User.username == username) | (User.email == email)).first():
            flash("Username or email already registered.", "danger")
        else:
            user = User(
                username=username,
                email=email,
                full_name=full_name or username,
                organization=organization,
                role=role,
            )
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            flash("Account created successfully! Please sign in.", "success")
            return redirect(url_for("auth.login"))

    return render_template("register.html")


@auth_bp.route("/logout")
@login_required
def logout():
    logout_user()
    flash("You have been logged out securely.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    reset_link = None
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        user = User.query.filter_by(email=email).first()
        if user:
            token = secrets.token_urlsafe(24)
            user.reset_token = token
            user.reset_token_expiry = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(minutes=30)
            db.session.commit()
            reset_link = url_for("auth.reset_password", token=token, _external=True)
            flash("Password reset token generated. Use the link below (demo local mode).", "success")
        else:
            flash("If that email exists, a password reset link has been generated.", "info")
    return render_template("forgot_password.html", reset_link=reset_link)


@auth_bp.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    user = User.query.filter_by(reset_token=token).first()
    if not user or not user.reset_token_expiry or user.reset_token_expiry < now:
        flash("Invalid or expired password reset token.", "danger")
        return redirect(url_for("auth.login"))

    if request.method == "POST":
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        if len(password) < 6 or password != confirm:
            flash("Passwords must match and be at least 6 characters.", "danger")
        else:
            user.set_password(password)
            user.reset_token = None
            user.reset_token_expiry = None
            db.session.commit()
            flash("Password updated! You can now log in.", "success")
            return redirect(url_for("auth.login"))

    return render_template("reset_password.html", token=token)


@auth_bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        action = request.form.get("action")
        if action == "update_profile":
            current_user.full_name = request.form.get("full_name", current_user.full_name).strip()
            current_user.organization = request.form.get("organization", current_user.organization).strip()
            db.session.commit()
            flash("Profile updated successfully.", "success")
        elif action == "change_password":
            curr_pw = request.form.get("current_password", "")
            new_pw = request.form.get("new_password", "")
            conf_pw = request.form.get("confirm_password", "")
            if not current_user.check_password(curr_pw):
                flash("Current password is incorrect.", "danger")
            elif len(new_pw) < 6 or new_pw != conf_pw:
                flash("New passwords must match and be at least 6 characters.", "danger")
            else:
                current_user.set_password(new_pw)
                db.session.commit()
                flash("Password changed successfully.", "success")
    return render_template("profile.html")

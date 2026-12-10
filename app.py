import os
import secrets
import sqlite3
import time
import io
import qrcode
import qrcode.image.svg
from flask import Flask, render_template, request, jsonify, session, redirect, flash
from werkzeug.security import generate_password_hash, check_password_hash

# Create the Flask app. Think of this as "starting the website".
app = Flask(__name__)

# The database is one file called gharmap.db, kept next to app.py.
BASE_FOLDER = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_FOLDER, "gharmap.db")


def load_secret_key():
    # The secret key signs the login cookie. It is made once and saved
    # in secret_key.txt. Never share this file with anyone.
    key_file = os.path.join(BASE_FOLDER, "secret_key.txt")
    if not os.path.exists(key_file):
        with open(key_file, "w") as file:
            file.write(secrets.token_hex(32))
    with open(key_file, "r") as file:
        return file.read().strip()


app.secret_key = load_secret_key()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
# When the site is online with HTTPS, we will also set SESSION_COOKIE_SECURE = True.

# Short codes used at the start of a house ID.
# To add another place later, add a new line here.
LOCALITY_CODES = {
    "janakpur": "jnk",
}

# Protection against password guessing.
# After 5 wrong tries for one email, that email is blocked for 5 minutes.
# (This list is kept in memory, so it is cleared when the server restarts.)
MAX_FAILED_LOGINS = 5
LOCK_SECONDS = 300
failed_logins = {}


def get_db():
    # Open the database file so we can read or write.
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    # Create the tables if they do not exist yet.
    # It is safe to run this every time the app starts.
    connection = get_db()
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS houses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            house_id TEXT NOT NULL UNIQUE,
            house_number INTEGER NOT NULL,
            ward_number INTEGER NOT NULL,
            locality TEXT NOT NULL,
            street_name TEXT,
            landmark TEXT,
            latitude REAL NOT NULL,
            longitude REAL NOT NULL,
            location_method TEXT NOT NULL,
            location_status TEXT NOT NULL DEFAULT 'pending',
            entrance_confirmed INTEGER NOT NULL DEFAULT 0,
            share_token TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE (locality, ward_number, house_number)
        )
        """
    )

    # The table for user accounts.
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            phone TEXT,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )

    # Add new columns to houses if they are missing.
    columns = [row["name"] for row in connection.execute("PRAGMA table_info(houses)")]
    if "user_id" not in columns:
        connection.execute("ALTER TABLE houses ADD COLUMN user_id INTEGER")
    # NEW in File 16: link control. link_active 1 = on, 0 = stopped.
    # link_expires_at is empty when the link never expires.
    if "link_active" not in columns:
        connection.execute(
            "ALTER TABLE houses ADD COLUMN link_active INTEGER NOT NULL DEFAULT 1"
        )
    if "link_expires_at" not in columns:
        connection.execute("ALTER TABLE houses ADD COLUMN link_expires_at TEXT")

    connection.commit()
    connection.close()


# Run once when the app starts.
init_db()


def make_locality_code(locality):
    # Turn a locality name into a short code, for example Janakpur -> jnk.
    name = locality.strip().lower()
    if name in LOCALITY_CODES:
        return LOCALITY_CODES[name]
    # If the place is not in our list, use its first 3 English letters.
    letters = "".join(ch for ch in name if ch.isascii() and ch.isalpha())
    if letters == "":
        return "loc"
    return letters[:3]


def fail(message, status_code=400):
    # Send a clear error message back to the browser.
    return jsonify({"success": False, "error": message}), status_code


def is_valid_email(email):
    # A simple check that an email looks like name@place.com
    if len(email) > 120 or " " in email or email.count("@") != 1:
        return False
    name_part, domain = email.split("@")
    return (
        name_part != ""
        and "." in domain
        and not domain.startswith(".")
        and not domain.endswith(".")
    )


def is_login_locked(email):
    # Is this email blocked because of too many wrong passwords?
    entry = failed_logins.get(email)
    if entry is None:
        return False
    count, first_time = entry
    if time.time() - first_time >= LOCK_SECONDS:
        del failed_logins[email]      # the 5 minutes are over
        return False
    return count >= MAX_FAILED_LOGINS


def record_failed_login(email):
    # Remember one more wrong password for this email.
    now = time.time()
    entry = failed_logins.get(email)
    if entry is None or now - entry[1] >= LOCK_SECONDS:
        failed_logins[email] = [1, now]
    else:
        entry[0] += 1


# File 15: the main address sends people to the right place.
@app.route("/")
def home():
    if session.get("user_id") is not None:
        return redirect("/home")
    return redirect("/login")


# File 12: create an account.
@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "GET":
        return render_template("signup.html", error=None, form={})

    full_name = request.form.get("full_name", "").strip()
    email = request.form.get("email", "").strip().lower()
    phone = request.form.get("phone", "").strip()
    password = request.form.get("password", "")
    password2 = request.form.get("password2", "")
    consent = request.form.get("consent")
    form = {"full_name": full_name, "email": email, "phone": phone}

    # Check the information, one thing at a time.
    error = None
    if len(full_name) < 2 or len(full_name) > 80:
        error = "Please enter your full name (2 to 80 letters)."
    elif not is_valid_email(email):
        error = "Please enter a valid email address."
    elif len(phone) > 20 or any(ch not in "0123456789+- " for ch in phone):
        error = "The phone number can only have numbers, spaces, + and -."
    elif len(password) < 8 or len(password) > 128:
        error = "The password must be 8 to 128 characters long."
    elif password != password2:
        error = "The two passwords do not match."
    elif consent is None:
        error = "Please tick the box to agree before creating an account."

    if error:
        return render_template("signup.html", error=error, form=form), 400

    # Save the account. The password is saved only as a scrambled code (hash).
    connection = get_db()
    try:
        cursor = connection.execute(
            "INSERT INTO users (full_name, email, phone, password_hash) VALUES (?, ?, ?, ?)",
            (full_name, email, phone, generate_password_hash(password)),
        )
        connection.commit()
        new_user_id = cursor.lastrowid
    except sqlite3.IntegrityError:
        return render_template(
            "signup.html",
            error="An account with this email already exists. Please log in instead.",
            form=form,
        ), 409
    finally:
        connection.close()

    # Log the new user in right away.
    session.clear()
    session["user_id"] = new_user_id
    return redirect("/home")


# File 13: log in.
@app.route("/login", methods=["GET", "POST"])
def login():
    # Already logged in? Go to the home page.
    if session.get("user_id") is not None:
        return redirect("/home")

    if request.method == "GET":
        return render_template("login.html", error=None, form={})

    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    form = {"email": email}

    if is_login_locked(email):
        return render_template(
            "login.html",
            error="Too many wrong attempts. Please wait 5 minutes and try again.",
            form=form,
        ), 429

    connection = get_db()
    user = connection.execute(
        "SELECT id, password_hash FROM users WHERE email = ?", (email,)
    ).fetchone()
    connection.close()

    # The same message is used for a wrong email and a wrong password.
    if user is None or not check_password_hash(user["password_hash"], password):
        record_failed_login(email)
        return render_template(
            "login.html", error="Incorrect email or password.", form=form
        ), 401

    failed_logins.pop(email, None)
    session.clear()
    session["user_id"] = user["id"]
    return redirect("/home")


# File 13: log out.
@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    return redirect("/login")


# File 14 (CHANGED in File 16): the home screen (profile and "My houses").
@app.route("/home")
def user_home():
    user_id = session.get("user_id")
    if user_id is None:
        return redirect("/login")

    connection = get_db()
    user = connection.execute(
        "SELECT full_name, email, phone, created_at FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()

    if user is None:
        connection.close()
        session.clear()
        return redirect("/login")

    # Only the houses that belong to this user.
    # link_expires_local shows the expiry time in Nepal time (UTC+5:45).
    # link_working is 1 only when the link is on and not expired.
    houses = connection.execute(
        "SELECT id, house_id, locality, ward_number, house_number, street_name, "
        "landmark, location_status, share_token, link_active, link_expires_at, "
        "datetime(link_expires_at, '+5 hours', '+45 minutes') AS link_expires_local, "
        "CASE WHEN link_active = 1 AND "
        "(link_expires_at IS NULL OR link_expires_at > datetime('now')) "
        "THEN 1 ELSE 0 END AS link_working "
        "FROM houses WHERE user_id = ? ORDER BY id DESC",
        (user_id,),
    ).fetchall()
    connection.close()

    return render_template(
        "home.html",
        user=user,
        houses=houses,
        base_url=request.host_url.rstrip("/"),
    )


# NEW in File 16: the owner changes the link of one of their own houses.
@app.route("/link-action", methods=["POST"])
def link_action():
    user_id = session.get("user_id")
    if user_id is None:
        return redirect("/login")

    try:
        house_row_id = int(request.form.get("house_row_id", ""))
    except ValueError:
        return redirect("/home")
    action = request.form.get("action", "")

    connection = get_db()
    try:
        # The house must belong to the logged-in user.
        house = connection.execute(
            "SELECT id FROM houses WHERE id = ? AND user_id = ?",
            (house_row_id, user_id),
        ).fetchone()
        if house is None:
            flash("House not found.", "error")
            return redirect("/home")

        if action == "share_1day":
            connection.execute(
                "UPDATE houses SET link_active = 1, "
                "link_expires_at = datetime('now', '+1 day') WHERE id = ?",
                (house_row_id,),
            )
            message = "Done. The link will work for 1 day."
        elif action == "share_7days":
            connection.execute(
                "UPDATE houses SET link_active = 1, "
                "link_expires_at = datetime('now', '+7 days') WHERE id = ?",
                (house_row_id,),
            )
            message = "Done. The link will work for 7 days."
        elif action == "share_always":
            connection.execute(
                "UPDATE houses SET link_active = 1, link_expires_at = NULL WHERE id = ?",
                (house_row_id,),
            )
            message = "Done. The link has no expiry date."
        elif action == "stop":
            connection.execute(
                "UPDATE houses SET link_active = 0 WHERE id = ?", (house_row_id,)
            )
            message = "Done. The link is stopped. Nobody can open it now."
        elif action == "new_link":
            connection.execute(
                "UPDATE houses SET share_token = ? WHERE id = ?",
                (secrets.token_urlsafe(16), house_row_id),
            )
            message = "Done. A new link was made. The old link does not work any more."
        else:
            flash("Please choose what you want to do with the link.", "error")
            return redirect("/home")

        connection.commit()
    finally:
        connection.close()

    flash(message, "success")
    return redirect("/home")


# File 14: the registration page, only for logged-in people.
@app.route("/add-house")
def add_house():
    if session.get("user_id") is None:
        return redirect("/login")
    return render_template("index.html")


# File 5: receive the registration form and save the house.
@app.route("/register", methods=["POST"])
def register():
    # File 15: only logged-in people can register a house.
    owner_id = session.get("user_id")
    if owner_id is None:
        return fail("Please log in first, then register your house.", 401)

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return fail("No information was received. Please try again.")

    # Read the text fields.
    locality = str(data.get("locality") or "").strip()
    street_name = str(data.get("street_name") or "").strip()
    landmark = str(data.get("landmark") or "").strip()
    location_method = data.get("location_method")

    # Read the number fields.
    try:
        ward_number = int(data.get("ward_number"))
        house_number = int(data.get("house_number"))
        latitude = float(data.get("latitude"))
        longitude = float(data.get("longitude"))
    except (TypeError, ValueError):
        return fail("Some numbers are missing or not valid. Please check the form.")

    # Check the information.
    if locality == "" or len(locality) > 80:
        return fail("Please enter your locality or tole (up to 80 letters).")
    if len(street_name) > 80 or len(landmark) > 80:
        return fail("Street name and landmark must be 80 letters or less.")
    if ward_number < 1 or ward_number > 99:
        return fail("Ward number must be between 1 and 99.")
    if house_number < 1 or house_number > 9999:
        return fail("House number must be between 1 and 9999.")

    # Rough box around Nepal. Anything outside is a mistake.
    if not (26.3 <= latitude <= 30.5 and 80.0 <= longitude <= 88.3):
        return fail("The marker is outside Nepal. Please place it on the map again.")

    if location_method not in ("gps", "map_click", "manual_correction"):
        return fail("Please choose your location on the map first.")
    if data.get("owner_confirmed") is not True:
        return fail("Please confirm that you are the owner or allowed to register this house.")

    # The status stays "pending" until the user confirms the marker.
    entrance_confirmed = 1 if data.get("entrance_confirmed") is True else 0
    location_status = "confirmed" if entrance_confirmed == 1 else "pending"

    # Build the house ID and the private link code.
    house_id = "{}-W{:02d}-H{:04d}".format(
        make_locality_code(locality), ward_number, house_number
    )
    share_token = secrets.token_urlsafe(16)

    connection = get_db()
    try:
        # Is this house number already used in the same locality and ward?
        existing = connection.execute(
            "SELECT 1 FROM houses "
            "WHERE lower(locality) = lower(?) AND ward_number = ? AND house_number = ?",
            (locality, ward_number, house_number),
        ).fetchone()
        if existing:
            return fail(
                "This house number is already registered in this locality and ward.", 409
            )

        # Save the house.
        connection.execute(
            """
            INSERT INTO houses (
                house_id, house_number, ward_number, locality,
                street_name, landmark, latitude, longitude,
                location_method, location_status, entrance_confirmed,
                share_token, user_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                house_id, house_number, ward_number, locality,
                street_name, landmark, latitude, longitude,
                location_method, location_status, entrance_confirmed,
                share_token, owner_id,
            ),
        )
        connection.commit()
    except sqlite3.IntegrityError:
        return fail("This house could not be saved because its ID already exists.", 409)
    finally:
        connection.close()

    # The private link.
    share_url = request.host_url.rstrip("/") + "/d/" + share_token

    return jsonify({"success": True, "house_id": house_id, "share_url": share_url})


# File 6 (CHANGED in File 16): the private link page. A delivery person opens /d/<code>.
# The link must be on and not expired.
@app.route("/d/<token>")
def destination(token):
    connection = get_db()
    house = connection.execute(
        "SELECT house_id, ward_number, locality, street_name, landmark, "
        "latitude, longitude, location_status, link_active, "
        "CASE WHEN link_expires_at IS NOT NULL AND link_expires_at <= datetime('now') "
        "THEN 1 ELSE 0 END AS link_expired "
        "FROM houses WHERE share_token = ?",
        (token,),
    ).fetchone()
    connection.close()

    if house is None:
        return "This link is not valid. Please ask the house owner for a new link.", 404
    if house["link_active"] != 1:
        return "This link was stopped by the house owner. Please ask for a new link.", 410
    if house["link_expired"] == 1:
        return "This link has expired. Please ask the house owner for a new link.", 410

    return render_template("destination.html", house=house)
# NEW in File 19: the QR code of one house link.
# Only the logged-in owner of the house can get it.
@app.route("/qr/<int:house_row_id>")
def house_qr(house_row_id):
    user_id = session.get("user_id")
    if user_id is None:
        return "Please log in.", 401

    connection = get_db()
    house = connection.execute(
        "SELECT share_token FROM houses WHERE id = ? AND user_id = ?",
        (house_row_id, user_id),
    ).fetchone()
    connection.close()

    if house is None:
        return "Not found.", 404

    # The text inside the QR code is the private link.
    link = request.host_url.rstrip("/") + "/d/" + house["share_token"]
    image = qrcode.make(
        link, image_factory=qrcode.image.svg.SvgPathImage, box_size=10, border=2
    )
    svg_data = io.BytesIO()
    image.save(svg_data)

    # no-store: the browser must not keep an old QR code after "Make a new link".
    return svg_data.getvalue(), 200, {
        "Content-Type": "image/svg+xml",
        "Cache-Control": "no-store",
    }


# NEW in File 21: the owner deletes one of their own houses.
@app.route("/delete-house", methods=["POST"])
def delete_house():
    user_id = session.get("user_id")
    if user_id is None:
        return redirect("/login")

    try:
        house_row_id = int(request.form.get("house_row_id", ""))
    except ValueError:
        return redirect("/home")

    connection = get_db()
    try:
        # The house must belong to the logged-in user.
        house = connection.execute(
            "SELECT house_id FROM houses WHERE id = ? AND user_id = ?",
            (house_row_id, user_id),
        ).fetchone()
        if house is None:
            flash("House not found.", "error")
            return redirect("/home")

        connection.execute(
            "DELETE FROM houses WHERE id = ? AND user_id = ?",
            (house_row_id, user_id),
        )
        connection.commit()
        deleted_id = house["house_id"]
    finally:
        connection.close()

    flash(
        "House " + deleted_id + " was deleted. Its private link does not work any more.",
        "success",
    )
    return redirect("/home")

# NEW in File 22: the profile page.
@app.route("/profile")
def profile():
    user_id = session.get("user_id")
    if user_id is None:
        return redirect("/login")

    connection = get_db()
    user = connection.execute(
        "SELECT full_name, email, phone FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    connection.close()

    if user is None:
        session.clear()
        return redirect("/login")

    return render_template("profile.html", user=user)


# NEW in File 22: save the new name and phone number.
@app.route("/profile/details", methods=["POST"])
def profile_details():
    user_id = session.get("user_id")
    if user_id is None:
        return redirect("/login")

    full_name = request.form.get("full_name", "").strip()
    phone = request.form.get("phone", "").strip()

    if len(full_name) < 2 or len(full_name) > 80:
        flash("Please enter your full name (2 to 80 letters).", "error")
        return redirect("/profile")
    if len(phone) > 20 or any(ch not in "0123456789+- " for ch in phone):
        flash("The phone number can only have numbers, spaces, + and -.", "error")
        return redirect("/profile")

    connection = get_db()
    try:
        connection.execute(
            "UPDATE users SET full_name = ?, phone = ? WHERE id = ?",
            (full_name, phone, user_id),
        )
        connection.commit()
    finally:
        connection.close()

    flash("Your profile was updated.", "success")
    return redirect("/profile")


# NEW in File 22: change the password.
@app.route("/profile/password", methods=["POST"])
def profile_password():
    user_id = session.get("user_id")
    if user_id is None:
        return redirect("/login")

    current_password = request.form.get("current_password", "")
    new_password = request.form.get("new_password", "")
    new_password2 = request.form.get("new_password2", "")

    connection = get_db()
    user = connection.execute(
        "SELECT email, password_hash FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    connection.close()

    if user is None:
        session.clear()
        return redirect("/login")

    email = user["email"]

    # Same protection as the login page: too many wrong tries = a short block.
    if is_login_locked(email):
        flash("Too many wrong attempts. Please wait 5 minutes and try again.", "error")
        return redirect("/profile")

    if not check_password_hash(user["password_hash"], current_password):
        record_failed_login(email)
        flash("Your current password is not correct.", "error")
        return redirect("/profile")

    if len(new_password) < 8 or len(new_password) > 128:
        flash("The new password must be 8 to 128 characters long.", "error")
        return redirect("/profile")
    if new_password != new_password2:
        flash("The two new passwords do not match.", "error")
        return redirect("/profile")
    if new_password == current_password:
        flash("The new password must be different from the current one.", "error")
        return redirect("/profile")

    # Save the new password as a scrambled code (hash).
    connection = get_db()
    try:
        connection.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (generate_password_hash(new_password), user_id),
        )
        connection.commit()
    finally:
        connection.close()

    failed_logins.pop(email, None)
    flash("Your password was changed.", "success")
    return redirect("/profile")

# This runs the website only when you start this file directly.
# NEW in File 17: the privacy policy page (anyone can open it).
# CHANGE the email on the next line to your real email address.
OPERATOR_NAME = "Rishant Jha, Model Multiple College (MMC)"
CONTACT_EMAIL = "rishantjha705@gmail.com"


@app.route("/privacy")
def privacy():
    return render_template(
        "privacy.html", operator_name=OPERATOR_NAME, contact_email=CONTACT_EMAIL
    )

if __name__ == "__main__":
    app.run(debug=True)
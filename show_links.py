import os
import sqlite3

# Find the database file next to this script.
BASE_FOLDER = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_FOLDER, "gharmap.db")

# Read all saved houses (this script only reads, it never changes anything).
connection = sqlite3.connect(DATABASE)
rows = connection.execute(
    "SELECT house_id, locality, ward_number, house_number, share_token "
    "FROM houses ORDER BY id"
).fetchall()
connection.close()

if len(rows) == 0:
    print("No houses saved yet.")

for house_id, locality, ward, number, token in rows:
    print(house_id, "|", locality, "| ward", ward, "| house number", number)
    print("    http://127.0.0.1:5000/d/" + token)
    print()
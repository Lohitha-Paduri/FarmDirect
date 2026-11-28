import sqlite3
import os

db_path = os.path.join(os.path.dirname(__file__), "farmdirect.db")

conn = sqlite3.connect(db_path)
cursor = conn.cursor()

cursor.execute("""
    SELECT id, name, email, role, phone, location, created_at
    FROM users
""")

users = cursor.fetchall()

print("\n========== FARM DIRECT USERS ==========\n")

for user in users:
    print("ID:", user[0])
    print("Name:", user[1])
    print("Email:", user[2])
    print("Role:", user[3])
    print("Phone:", user[4])
    print("Location:", user[5])
    print("Registered:", user[6])
    print("------------------------------------")

print("Total users:", len(users))

conn.close()
import sys
import bcrypt
import sqlite3
import uuid

print(f"Python version: {sys.version}")
print(f"bcrypt version: {bcrypt.__version__}")

def hash_password(password: str) -> str:
    pwd_bytes = password.encode('utf-8')
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(pwd_bytes, salt)
    return hashed.decode('utf-8')

def verify_password(plain_password: str, hashed_password: str) -> bool:
    pwd_bytes = plain_password.encode('utf-8')
    hashed_bytes = hashed_password.encode('utf-8')
    return bcrypt.checkpw(pwd_bytes, hashed_bytes)

try:
    password = "TestPassword123"
    hashed = hash_password(password)
    print(f"Direct bcrypt hashing successful: {hashed}")
    
    if verify_password(password, hashed):
        print("Direct bcrypt verification successful")
    else:
        print("Direct bcrypt verification failed")
except Exception as e:
    print(f"Direct bcrypt failed: {e}")

# Test DB insertion with new hash
db_path = "analysis.db"
try:
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    user_id = str(uuid.uuid4())
    email = f"test_bcrypt_{user_id[:8]}@example.com"
    try:
        cursor.execute("""
            INSERT INTO users (id, email, password_hash, first_name, last_name, is_active, is_verified)
            VALUES (?, ?, ?, ?, ?, 1, 0)
        """, (user_id, email, hashed, "Test", "Bcrypt"))
        print("User insertion with bcrypt hash successful")
        conn.rollback()
        print("Transaction rolled back")
    except Exception as e:
        print(f"User insertion failed: {e}")
        
    conn.close()
except Exception as e:
    print(f"Database operation failed: {e}")

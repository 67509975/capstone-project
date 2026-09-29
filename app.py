from flask import Flask, request, jsonify
import sqlite3

app = Flask(__name__)

# Phase 1: Minimal Messaging System (Starter Code)
def get_db():
    conn = sqlite3.connect(':memory:')
    conn.execute('CREATE TABLE messages (id INTEGER PRIMARY KEY, sender TEXT, receiver TEXT, content TEXT)')
    return conn

@app.route('/send', methods=['POST'])
def send_message():
    # TODO: Implement secure sending
    return "Message Sent (Placeholder)"

@app.route('/view')
def view_messages():
    # TODO: Implement secure viewing (Watch out for IDOR!)
    return "Messages List (Placeholder)"

@app.route('/')
def index():
    return "<h1>SecureDev Capstone</h1><p>Build, Secure, and Audit your messaging feature.</p>"

if __name__ == '__main__':
    app.run(debug=True, port=5000)

from pymongo import MongoClient

client = MongoClient("mongodb://localhost:27017/", serverSelectionTimeoutMS=5000)

db = client["todo_db"]
collection = db["todo_data"]

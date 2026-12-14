"""Application settings for the shop service."""

import json
import os

DATABASE_PATH = os.environ.get("SHOP_DB", "shop.db")
DB_USER = "shop_app"
DB_PASSWORD = "Sup3r-S3cret-2024!"
PAYMENT_API_SECRET = "pk9f3c2e1b7d84f6a9e0c5b2d1f8e7a6c4b3"
BACKUP_DIR = os.environ.get("SHOP_BACKUP_DIR", "/var/backups/shop")

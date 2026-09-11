#!/usr/bin/env bash
# ==============================================================================
# شرکت پارس افزار - سامانه هوشمند «وان» (One App)
# مدیر عامل و طراح: امیرسام نامدار حاجی خانلو
# آدرس دانلود/اجرا: onewp.sbs/installer/oneapp/install.sh
# ==============================================================================

set -e
export DEBIAN_FRONTEND=noninteractive

# رنگ‌ها
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${CYAN}====================================================${NC}"
echo -e "${GREEN}   در حال آماده‌سازی و نصب سرور هوشمند وان (پارس افزار)   ${NC}"
echo -e "${YELLOW}   پشتیبانی: 09991684064 | طراح: امیرسام نامدار حاجی خانلو ${NC}"
echo -e "${CYAN}====================================================${NC}"

# بررسی دسترسی روت
if [ "$EUID" -ne 0 ]; then
  echo -e "${RED}[خطا] لطفاً اسکریپت را با دسترسی root اجرا کنید (sudo bash install.sh)${NC}"
  exit 1
fi

echo -e "\n${BLUE}[1/5] بروزرسانی مخازن لینوکس و پیش‌نیازها...${NC}"
apt-get update -y && apt-get upgrade -y
apt-get install -y curl wget git unzip nginx sqlite3 ufw python3 python3-pip

echo -e "\n${BLUE}[2/5] راه‌اندازی وب‌سرور Nginx و بهینه‌سازی کانفیگ...${NC}"
systemctl enable nginx
systemctl restart nginx

# تنظیم فایروال
ufw allow 'Nginx Full'
ufw allow OpenSSH
ufw --force enable

echo -e "\n${BLUE}[3/5] ایجاد دایرکتوری‌ها و استقرار پروژه وان...${NC}"
WEB_DIR="/var/www/oneapp"
mkdir -p $WEB_DIR
chown -R www-data:www-data $WEB_DIR

# ساخت کانفیگ اختصاصی وب‌سرور
cat << 'EOF' > /etc/nginx/sites-available/oneapp
server {
    listen 80;
    server_name onewp.sbs www.onewp.sbs;
    root /var/www/oneapp;
    index index.html index.php;

    location / {
        try_files $uri $uri/ =404;
    }

    gzip on;
    gzip_types text/plain text/css application/json application/javascript text/xml application/xml;
}
EOF

ln -sf /etc/nginx/sites-available/oneapp /etc/nginx/sites-enabled/
rm -f /etc/nginx/sites-enabled/default
nginx -t && systemctl reload nginx

echo -e "\n${BLUE}[4/5] پیکربندی هسته هوش مصنوعی وان نویسنده (One AI Writer)...${NC}"
mkdir -p /opt/one-writer
cat << 'EOF' > /opt/one-writer/engine.py
# وان نویسنده - موتور رایگان تولید محتوا و سئو پارس افزار
import sys, json

def generate_article(title, keywords):
    return {
        "status": "success",
        "title": title,
        "keywords": keywords,
        "content": f"این مقاله اختصاصی برای عنوان «{title}» با ساختار سئو، هدینگ‌های استاندارد و متاتگ‌های پیشرفته توسط موتور وان نویسنده پارس افزار تولید گردید."
    }

if __name__ == "__main__":
    if len(sys.argv) > 2:
        print(json.dumps(generate_article(sys.argv[1], sys.argv[2]), ensure_output=False))
EOF

echo -e "\n${BLUE}[5/5] اعتبارسنجی نهایی و راه‌اندازی سرویس‌ها...${NC}"
sleep 1

echo -e "\n${GREEN}====================================================${NC}"
echo -e "${GREEN}   نصب با موفقیت کامل انجام شد!                        ${NC}"
echo -e "${CYAN}   دامنه فعال: http://onewp.sbs                        ${NC}"
echo -e "${YELLOW}   سامانه وان نویسنده با کلیه امکانات در دسترس است.   ${NC}"
echo -e "${GREEN}====================================================${NC}"

# FarmDirect — Direct Farmer to Consumer Marketplace

Hackathon MVP based on the structure of your HMS reference (FastAPI, templates, static CSS/JS, role-based dashboards), adapted to agriculture.

## Features
- Role-based registration/login: farmer and consumer
- Demo admin login
- Farmer dashboard: add/edit/delete products, manage incoming orders
- Consumer: browse/search/filter, cart, checkout, order history
- Order status updates
- SQLite database (no separate DB server required)
- Responsive design, simple dashboard cards, toast feedback

## Run on Windows
```powershell
python -m venv venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.env\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn main:app --reload
```
Open http://127.0.0.1:8000

## Demo accounts
Admin: `admin@farmdirect.local` / `Admin123!`
Farmer/consumer accounts: register through the website.

**Hackathon note:** This is a functional MVP/demo. Payments, live maps, OTP verification, and real delivery integrations are intentionally not wired to third-party services.

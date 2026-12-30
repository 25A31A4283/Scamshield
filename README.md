# ScamShield
AI scam message detector for India: rules engine + Gemini, English/Hindi, Family Share.

## Run locally
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env    # add your GEMINI_API_KEY
uvicorn main:app --reload
open http://127.0.0.1:5500/scamshield-multilang.html
Live demo url: https://unusual-gleeful-reactor.ngrok-free.dev 
and click visit site there you can see our live demo link if its shows any type of error you can refresh page and you can see it


## Deploy (Render)
Build: `pip install -r requirements.txt`
Start: `uvicorn main:app --host 0.0.0.0 --port $PORT`
Add GEMINI_API_KEY as an environment variable (never commit it).

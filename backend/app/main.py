from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.models.database import create_database
from app.api.routes import router
app=FastAPI(title='MailTrace AI',description='Email threat triage and forensic intelligence prototype',version='2.0.0')
app.add_middleware(CORSMiddleware,allow_origins=['http://localhost:5173','http://127.0.0.1:5173'],allow_credentials=True,allow_methods=['*'],allow_headers=['*'])
create_database(); app.include_router(router,prefix='/api')
@app.get('/')
def root(): return {'message':'MailTrace AI API','docs':'/docs'}

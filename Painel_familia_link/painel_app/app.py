import os, sqlite3, secrets, json, re, functools, time
from flask import Flask, request, session, jsonify, send_from_directory, abort
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix
app=Flask(__name__)
app.secret_key=os.environ['SECRET_KEY']
app.config.update(SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Lax',SESSION_COOKIE_SECURE=os.environ.get('LOCAL_DEV')!='1',MAX_CONTENT_LENGTH=100000)
DB=os.environ.get('DB_PATH','familia.sqlite3')
def conn():
 c=sqlite3.connect(DB,timeout=15);c.row_factory=sqlite3.Row;return c
def init():
 with conn() as c:
  c.executescript('CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,nome TEXT,hash TEXT,admin INTEGER); CREATE TABLE IF NOT EXISTS invites(token TEXT PRIMARY KEY); CREATE TABLE IF NOT EXISTS docs(path TEXT PRIMARY KEY,data TEXT); CREATE TABLE IF NOT EXISTS attempts(ip TEXT PRIMARY KEY,n INTEGER,t REAL);')
init()
@app.cli.command('invite')
def invite():
 token=secrets.token_urlsafe(24)
 with conn() as c:c.execute('INSERT INTO invites VALUES (?)',(token,))
 print('Código de convite de uso único:',token)
@app.cli.command('admin')
def admin():
 token=secrets.token_urlsafe(24)
 with conn() as c:c.execute('INSERT INTO invites VALUES (?)',('admin:'+token,))
 print('Código de administrador de uso único:',token)
@app.after_request
def headers(r):
 r.headers['Cache-Control']='no-store';r.headers['X-Content-Type-Options']='nosniff';r.headers['X-Frame-Options']='DENY';r.headers['Referrer-Policy']='same-origin';return r
@app.get('/')
def home():return send_from_directory('.', 'index.html')
@app.get('/api/session')
def status():
 session.setdefault('csrf',secrets.token_urlsafe(24))
 return jsonify(uid=session.get('uid'),admin=session.get('admin',False),csrf=session['csrf'])
@app.before_request
def csrf():
 if request.method=='POST' and not secrets.compare_digest(request.headers.get('X-CSRF-Token',''),session.get('csrf','!')):abort(403)
@app.post('/api/auth')
def auth():
 d=request.get_json() or {}; email=str(d.get('email','')).strip().lower();pw=str(d.get('password',''));ip=request.remote_addr or 'unknown'
 if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email) or len(email)>254 or not 8<=len(pw)<=128:return jsonify(error='E-mail ou senha inválidos (mínimo 8 caracteres).'),400
 with conn() as c:
  a=c.execute('SELECT * FROM attempts WHERE ip=?',(ip,)).fetchone();now=time.time()
  if a and now-a['t']<300 and a['n']>=10:return jsonify(error='Tente novamente em 5 minutos.'),429
  n=a['n']+1 if a and now-a['t']<300 else 1
  c.execute('INSERT OR REPLACE INTO attempts VALUES (?,?,?)',(ip,n,now))
  u=c.execute('SELECT * FROM users WHERE id=?',(email,)).fetchone()
  if d.get('mode')=='register':
   token=str(d.get('invite','')); inv=c.execute('SELECT token FROM invites WHERE token IN (?,?)',(token,'admin:'+token)).fetchone() if token else None
   nome=str(d.get('nome','')).strip()[:80]
   if not inv or u or not nome:return jsonify(error='Convite inválido ou cadastro indisponível.'),400
   uid=secrets.token_hex(16);isadmin=inv['token'].startswith('admin:')
   c.execute('INSERT INTO users VALUES (?,?,?,?)',(email,nome,generate_password_hash(pw),int(isadmin)))
   c.execute('DELETE FROM invites WHERE token=?',(inv['token'],))
   c.execute('INSERT INTO docs VALUES (?,?)',('membros/'+uid,json.dumps({'nome':nome})))
   uidval=uid
  else:
   if not u or not check_password_hash(u['hash'],pw):return jsonify(error='Credenciais inválidas.'),401
   uidval=u['hash'].split('$')[0] # identity is stored separately in membership mapping
   uidval=c.execute("SELECT data FROM docs WHERE path=?",('identity/'+email,)).fetchone()
   if not uidval:return jsonify(error='Cadastro indisponível.'),400
   uidval=json.loads(uidval['data'])['uid'];isadmin=bool(u['admin'])
  if d.get('mode')=='register':c.execute('INSERT INTO docs VALUES (?,?)',('identity/'+email,json.dumps({'uid':uidval})))
  c.execute('DELETE FROM attempts WHERE ip=?',(ip,))
 session.clear();session.update(uid=uidval,admin=isadmin,csrf=secrets.token_urlsafe(24));return jsonify(ok=True)
@app.post('/api/logout')
def logout():session.clear();return jsonify(ok=True)
def allowed(path,write=False):
 uid=session.get('uid');p=path.split('/')
 if not uid or any(not re.fullmatch(r'[\w-]+',x) for x in p):return False
 if p[0] in ('metas','conjunto') and len(p)==2:return p[0]!='metas' or not write or session.get('admin',False)
 if p[0]=='guardado' and len(p)==2:return not write or p[1]==uid
 if p[0]=='data' and len(p)>=3 and p[1]=='users':return p[2]==uid and (len(p)==4 or (len(p)==6 and p[3]=='lists' and p[4] in ('meses','enviadas')))
 if p[0]=='cobrancas' and len(p)==4 and p[2]=='itens':return not write and p[1]==uid
 if p[0]=='avisos' and len(p)==4 and p[2]=='itens':return not write and p[1]==uid
 return False
# Cross-user charges are handled only by dedicated validated endpoints.
@app.get('/api/snapshot')
def snapshot():
 uid=session.get('uid');
 if not uid:abort(401)
 out={}
 with conn() as c:
  for r in c.execute('SELECT path,data FROM docs'):
   path=r['path'];v=json.loads(r['data']);parts=path.split('/')
   if (parts[0]=='membros' and len(parts)==2) or allowed(path):out[path]=v
 return jsonify(out)
@app.post('/api/write')
def write():
 d=request.get_json() or {};path=str(d.get('path',''));v=d.get('value');uid=session.get('uid')
 if not allowed(path,True):abort(403)
 if v is not None and not isinstance(v,dict):abort(400)
 with conn() as c:
  if v is None:c.execute('DELETE FROM docs WHERE path=?',(path,))
  else:c.execute('INSERT OR REPLACE INTO docs VALUES (?,?)',(path,json.dumps(v)))
 return jsonify(ok=True)
@app.post('/api/charge')
def charge():
 uid=session.get('uid');d=request.get_json() or {};p=d.get('para');id=d.get('id');v=d.get('value') or {};op=d.get('op')
 if not uid or not isinstance(p,str) or not isinstance(id,str) or not re.fullmatch(r'[\w-]+',p) or not re.fullmatch(r'[\w-]+',id) or p==uid:abort(400)
 with conn() as c:
  if not c.execute('SELECT 1 FROM docs WHERE path=?',('membros/'+p,)).fetchone():abort(400)
  cp='cobrancas/'+p+'/itens/'+id;sp='data/users/'+uid+'/lists/enviadas/'+id
  old=c.execute('SELECT data FROM docs WHERE path=?',(cp,)).fetchone();old=json.loads(old['data']) if old else None
  if op=='create':
   if old or not isinstance(v.get('desc'),str) or not isinstance(v.get('v'),(int,float)) or not 0<v['v']<1e9 or not re.fullmatch(r'\d{4}-\d{2}',str(v.get('mes',''))):abort(400)
   charge={'de':uid,'desc':v['desc'][:300],'v':v['v'],'mes':v['mes'],'pago':False,'ok':False};sent={'para':p,'desc':charge['desc'],'v':charge['v'],'mes':charge['mes'],'ok':False}
  elif not old or old.get('de')!=uid:abort(403)
  elif op=='confirm':charge={**old,'pago':True,'ok':True};sent={'para':p,'desc':old['desc'],'v':old['v'],'mes':old['mes'],'ok':True}
  elif op=='delete':
   c.execute('DELETE FROM docs WHERE path IN (?,?)',(cp,sp));return jsonify(ok=True)
  else:abort(400)
  c.execute('INSERT OR REPLACE INTO docs VALUES (?,?)',(cp,json.dumps(charge)));c.execute('INSERT OR REPLACE INTO docs VALUES (?,?)',(sp,json.dumps(sent)))
 return jsonify(ok=True)
@app.post('/api/paid')
def paid():
 uid=session.get('uid');d=request.get_json() or {};id=str(d.get('id',''))
 if not uid or not re.fullmatch(r'[\w-]+',id):abort(400)
 with conn() as c:
  path='cobrancas/'+uid+'/itens/'+id;r=c.execute('SELECT data FROM docs WHERE path=?',(path,)).fetchone()
  if not r:abort(404)
  v=json.loads(r['data']);v['pago']=True;c.execute('UPDATE docs SET data=? WHERE path=?',(json.dumps(v),path))
  c.execute('INSERT OR REPLACE INTO docs VALUES (?,?)',('avisos/'+v['de']+'/itens/'+id,json.dumps({'pago':True})))
 return jsonify(ok=True)
if __name__=='__main__':app.run(host='127.0.0.1',port=5000)

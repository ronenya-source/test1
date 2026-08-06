const crypto = require('crypto');
const path = require('path');
const express = require('express');
const cookieParser = require('cookie-parser');
const helmet = require('helmet');
const { pool, migrate } = require('./db');

const app = express();
const port = Number(process.env.PORT || 3000);
const maxTickets = Math.min(20, Math.max(1, Number(process.env.MAX_TICKETS || 10)));
const adminPassword = process.env.ADMIN_PASSWORD || '';
const sessionSecret = process.env.SESSION_SECRET || '';
if (adminPassword.length < 12 || sessionSecret.length < 32) throw new Error('Set a strong ADMIN_PASSWORD and SESSION_SECRET');

app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc:["'self'"], styleSrc:["'self'","https://fonts.googleapis.com"], fontSrc:["'self'","https://fonts.gstatic.com"], scriptSrc:["'self'"], imgSrc:["'self'","data:"] } } }));
app.use(express.json({ limit: '30kb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, '..', 'public'), { extensions: ['html'] }));

const safeEqual = (a,b) => { const x=Buffer.from(String(a)), y=Buffer.from(String(b)); return x.length===y.length && crypto.timingSafeEqual(x,y); };
function makeToken() { const expires=Date.now()+8*60*60*1000; const body=Buffer.from(JSON.stringify({expires})).toString('base64url'); const sig=crypto.createHmac('sha256',sessionSecret).update(body).digest('base64url'); return `${body}.${sig}`; }
function isAdmin(req) { try { const [body,sig]=(req.cookies.admin_session||'').split('.'); const expected=crypto.createHmac('sha256',sessionSecret).update(body).digest('base64url'); return safeEqual(sig,expected) && JSON.parse(Buffer.from(body,'base64url')).expires>Date.now(); } catch { return false; } }
const requireAdmin=(req,res,next)=>isAdmin(req)?next():res.status(401).json({error:'unauthorized'});
const text=(value,max)=>typeof value==='string'?value.trim().slice(0,max):'';

app.get('/api/config', (_req,res) => res.json({
  name:{he:process.env.EVENT_NAME_HE||'ערב חגיגי',en:process.env.EVENT_NAME_EN||'Celebration Evening'},
  venue:{he:process.env.EVENT_VENUE_HE||'אולם האירועים',en:process.env.EVENT_VENUE_EN||'The Event Hall'},
  date:process.env.EVENT_DATE||'', ticketPrice:Number(process.env.TICKET_PRICE||250), maxTickets
}));

app.post('/api/registrations', async (req,res,next) => {
  try {
    const fullName=text(req.body.fullName,120), phone=text(req.body.phone,30), email=text(req.body.email,254), notes=text(req.body.notes,1000);
    const tickets=Number(req.body.tickets), language=req.body.language==='en'?'en':'he';
    if (fullName.length<2 || !/^[+\d][\d\s().-]{6,29}$/.test(phone) || !Number.isInteger(tickets) || tickets<1 || tickets>maxTickets || (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))) return res.status(400).json({error:'invalid_input'});
    const result=await pool.query('INSERT INTO registrations (full_name,phone,email,tickets,language,notes) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id,created_at',[fullName,phone,email||null,tickets,language,notes||null]);
    res.status(201).json({ok:true,registration:result.rows[0]});
  } catch(e){ next(e); }
});

app.post('/api/admin/login',(req,res)=>{ if(!safeEqual(req.body.password||'',adminPassword)) return res.status(401).json({error:'invalid_credentials'}); res.cookie('admin_session',makeToken(),{httpOnly:true,sameSite:'strict',secure:process.env.NODE_ENV==='production',maxAge:8*60*60*1000}); res.json({ok:true}); });
app.post('/api/admin/logout',(_req,res)=>{ res.clearCookie('admin_session'); res.json({ok:true}); });
app.get('/api/admin/session',(req,res)=>res.json({authenticated:isAdmin(req)}));
app.get('/api/admin/registrations',requireAdmin,async(_req,res,next)=>{ try { const r=await pool.query('SELECT id,full_name,phone,email,tickets,language,notes,status,created_at FROM registrations ORDER BY created_at DESC'); res.json({registrations:r.rows}); } catch(e){next(e);} });
app.patch('/api/admin/registrations/:id',requireAdmin,async(req,res,next)=>{ try { const status=req.body.status; if(!['confirmed','cancelled'].includes(status)) return res.status(400).json({error:'invalid_status'}); const r=await pool.query('UPDATE registrations SET status=$1 WHERE id=$2 RETURNING id,status',[status,req.params.id]); if(!r.rowCount)return res.status(404).json({error:'not_found'}); res.json(r.rows[0]); }catch(e){next(e);} });
app.get('/api/admin/export.csv',requireAdmin,async(_req,res,next)=>{ try { const r=await pool.query('SELECT id,full_name,phone,email,tickets,language,notes,status,created_at FROM registrations ORDER BY created_at DESC'); const esc=v=>'"'+String(v??'').replaceAll('"','""')+'"'; const csv='\uFEFF'+['ID','Name','Phone','Email','Tickets','Language','Notes','Status','Created'].join(',')+'\n'+r.rows.map(x=>[x.id,x.full_name,x.phone,x.email,x.tickets,x.language,x.notes,x.status,x.created_at.toISOString()].map(esc).join(',')).join('\n'); res.type('text/csv').attachment('registrations.csv').send(csv); }catch(e){next(e);} });

app.use((err,_req,res,_next)=>{ console.error(err); res.status(500).json({error:'server_error'}); });
migrate().then(()=>app.listen(port,()=>console.log(`Listening on ${port}`))).catch(e=>{console.error(e);process.exit(1);});

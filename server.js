const cors = require('cors');
app.use(cors());

require('dotenv').config();
var express = require('express');
var crypto = require('crypto');
var Gun = require('gun');
var http = require('http');

var app = express();
var PORT = process.env.PORT || 3000;
var WEBHOOK_SECRET = process.env.WEBHOOK_SECRET || '';
var GUN_PEERS = (process.env.GUN_PEERS || '').split(',').filter(Boolean);

app.use('/webhook', express.raw({ type: 'application/json' }));
app.use(express.json());

var server = http.createServer(app);
var db = Gun({ web: server, peers: GUN_PEERS, radisk: false });

function validarAssinatura(req) {
  if (!WEBHOOK_SECRET) return true;
  var sig = req.headers['x-wc-webhook-signature'];
  if (!sig) return false;
  var expected = crypto.createHmac('sha256', WEBHOOK_SECRET)
    .update(req.body).digest('base64');
  return sig === expected;
}

function ehCarteiraValida(e) {
  return typeof e === 'string' && /^0x[a-fA-F0-9]{40}$/.test(e);
}

function extrairCarteira(pedido) {
  if (pedido.billing && pedido.billing.wallet_address)
    return pedido.billing.wallet_address;
  var meta = pedido.meta_data || [];
  var campo = meta.find(function(m) {
    return m.key === 'billing_wallet_address' || m.key === '_billing_wallet_address';
  });
  return campo ? campo.value : null;
}

app.get('/', function(req, res) {
  res.json({ status: 'online', servico: 'Metanoia Hub Relay' });
});

app.post('/webhook', function(req, res) {
  if (!validarAssinatura(req))
    return res.status(401).json({ erro: 'Assinatura invalida' });

  var pedido;
  try { pedido = JSON.parse(req.body.toString()); }
  catch(e) { return res.status(400).json({ erro: 'JSON invalido' }); }

  var status = pedido.status;
  if (status !== 'processing' && status !== 'completed')
    return res.status(200).json({ mensagem: 'Status ignorado' });

  var carteira = extrairCarteira(pedido);
  if (!carteira || !ehCarteiraValida(carteira))
    return res.status(422).json({ erro: 'Carteira invalida ou ausente' });

  var w = carteira.toLowerCase();
  db.get('metanoia').get('alunos').get(w).put({
    acesso: true,
    timestamp: Date.now(),
    permissao: 'membro_soberano',
    data_adesao: new Date().toISOString(),
    pedidoId: pedido.id
  }, function(ack) {
    if (ack.err) return res.status(500).json({ erro: 'Falha GunDB' });
    console.log('Acesso liberado:', w);
    res.status(200).json({ mensagem: 'OK', carteira: w });
  });
});

app.get('/aluno/:carteira', function(req, res) {
  var w = req.params.carteira.toLowerCase();
  if (!ehCarteiraValida(w)) return res.status(400).json({ erro: 'Carteira invalida' });
  db.get('metanoia').get('alunos').get(w).once(function(data) {
    res.json({ carteira: w, acesso: !!(data && data.acesso) });
  });
});

server.listen(PORT, function() {
  console.log('Metanoia Relay online na porta', PORT);
});

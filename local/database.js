// modo local: mesmas funções do Firebase usadas pelo app, gravando pelo servidor deste computador
async function api(op, caminho, valor) {
  const r = await fetch('/api', {method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({op, caminho, valor})})
    .catch(() => { throw new Error('o Portafoglio foi fechado; abra de novo'); });
  if (!r.ok) throw new Error('não consegui gravar no computador');
  return r.json();
}
export const getDatabase = () => ({});
export const ref = (db, p) => ({p});
export const get = async r => { const {valor} = await api('get', r.p); return {val: () => valor}; };
export const set = (r, v) => api('set', r.p, v);
export const update = (r, v) => api('update', r.p, v);
export const push = async () => {}; // histórico de acessos não existe no modo local
export const query = r => r, limitToLast = () => null;
const semAvisos = () => () => {};
export const onChildAdded = semAvisos, onChildChanged = semAvisos, onChildRemoved = semAvisos;
export const runTransaction = async () => ({}), connectDatabaseEmulator = () => {};

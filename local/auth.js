// modo local: um único usuário neste computador; quem protege os dados é a senha do cofre
window.PF_LOCAL = true;
const usuario = {uid: 'local', email: 'este computador', emailVerified: true};
export const getAuth = () => ({currentUser: usuario});
export const onAuthStateChanged = (auth, f) => { setTimeout(() => f(usuario), 0); };
const nada = async () => {};
export { nada as signInWithEmailAndPassword, nada as createUserWithEmailAndPassword, nada as sendEmailVerification, nada as sendPasswordResetEmail, nada as signOut, nada as reauthenticateWithCredential, nada as updatePassword, nada as connectAuthEmulator };
export const getMultiFactorResolver = () => null;
export const multiFactor = () => ({enrolledFactors: []});
export const TotpMultiFactorGenerator = {}, EmailAuthProvider = {};

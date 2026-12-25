/* =====================================================================
   VERA 3.0 Cloud Sync — Firebase Auth (Google Sign-In) + Firestore
   Zero-knowledge vault notes: only VERA3 AES-256-GCM envelopes are sent.
   ===================================================================== */
import { initializeApp } from 'https://www.gstatic.com/firebasejs/11.0.2/firebase-app.js';
import {
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
  signOut as fbSignOut,
} from 'https://www.gstatic.com/firebasejs/11.0.2/firebase-auth.js';
import {
  addDoc,
  collection,
  deleteDoc,
  doc,
  getFirestore,
  onSnapshot,
  query,
  serverTimestamp,
  setDoc,
  where,
} from 'https://www.gstatic.com/firebasejs/11.0.2/firebase-firestore.js';

const FIREBASE_CONFIG = Object.freeze({
  apiKey: 'AIzaSyCuX_O9rv26PFX98Jbn6WFq6mBPIu3o3RE',
  appId: '1:920682716624:web:8b19461cf8fe17982cedd5',
  authDomain: 'phat-slate-f4flp.firebaseapp.com',
  messagingSenderId: '920682716624',
  projectId: 'phat-slate-f4flp',
  projectNumber: '920682716624',
  storageBucket: 'phat-slate-f4flp.firebasestorage.app',
  version: '2',
  firestoreDatabaseId: 'vera-clear-web-db',
});

const VERA3_RE = /^VERA3:[0-9]{6,7}:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/;

const app = initializeApp(FIREBASE_CONFIG);
const auth = getAuth(app);
const db = getFirestore(app, FIREBASE_CONFIG.firestoreDatabaseId);
const provider = new GoogleAuthProvider();
provider.setCustomParameters({ prompt: 'select_account' });

let unsubWorkspace = null;
let unsubVault = null;
let lastRemoteJson = '';

function emit(name, detail) {
  window.dispatchEvent(new CustomEvent(name, { detail }));
}

function handleFirestoreError(error, operationType, path) {
  const u = auth.currentUser;
  const errInfo = {
    error: error instanceof Error ? error.message : String(error),
    operationType,
    path,
    authInfo: {
      userId: u?.uid ?? null,
      email: u?.email ?? null,
      emailVerified: u?.emailVerified ?? null,
      isAnonymous: u?.isAnonymous ?? null,
      tenantId: u?.tenantId ?? null,
      providerInfo: u?.providerData?.map(p => ({ providerId: p.providerId, email: p.email })) || [],
    },
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  emit('vera:sync-status', { state: 'error', message: errInfo.error });
  throw new Error(JSON.stringify(errInfo));
}

function normalizeLocalhost() {
  try {
    const u = new URL(window.location.href);
    if (u.hostname === '127.0.0.1') {
      u.hostname = 'localhost';
      window.location.replace(u.toString());
      return true;
    }
  } catch {}
  return false;
}

function cleanupListeners() {
  if (unsubWorkspace) { unsubWorkspace(); unsubWorkspace = null; }
  if (unsubVault) { unsubVault(); unsubVault = null; }
  lastRemoteJson = '';
}

onAuthStateChanged(auth, user => {
  cleanupListeners();
  if (!user) {
    emit('vera:auth', { user: null });
    emit('vera:vault-notes', { notes: [] });
    emit('vera:sync-status', { state: 'local', message: 'Local-only mode' });
    return;
  }

  emit('vera:auth', {
    user: {
      uid: user.uid,
      email: user.email || '',
      displayName: user.displayName || 'VERA User',
      photoURL: user.photoURL || '',
    },
  });
  emit('vera:sync-status', { state: 'syncing', message: 'Connecting to cloud…' });

  const wsRef = doc(db, 'workspaces', user.uid);
  unsubWorkspace = onSnapshot(
    wsRef,
    snap => {
      if (snap.exists()) {
        const data = snap.data();
        const serialized = JSON.stringify({
          theme: data.theme, calm: data.calm, currency: data.currency,
          activePb: data.activePb, subs: data.subs, civicDone: data.civicDone,
          meds: data.meds, markers: data.markers,
        });
        if (serialized !== lastRemoteJson) {
          lastRemoteJson = serialized;
          emit('vera:remote-state', { state: data, hasRemote: true });
        }
        emit('vera:sync-status', { state: 'synced', message: 'Synced privately across devices' });
      } else {
        emit('vera:remote-state', { state: null, hasRemote: false });
        emit('vera:sync-status', { state: 'synced', message: 'Ready — first save creates cloud backup' });
      }
    },
    err => handleFirestoreError(err, 'get', `workspaces/${user.uid}`)
  );

  const notesQuery = query(collection(db, 'vaultNotes'), where('ownerId', '==', user.uid));
  unsubVault = onSnapshot(
    notesQuery,
    snap => {
      const notes = snap.docs
        .map(d => ({ id: d.id, ...d.data() }))
        .sort((a, b) => (b.updatedAt?.seconds || 0) - (a.updatedAt?.seconds || 0));
      emit('vera:vault-notes', { notes });
    },
    err => handleFirestoreError(err, 'list', 'vaultNotes')
  );
});

async function signIn() {
  if (normalizeLocalhost()) return null;
  if (window.self !== window.top) {
    emit('vera:auth-fallback', { url: window.location.href, reason: 'embedded' });
    return null;
  }
  try {
    const res = await signInWithPopup(auth, provider);
    return res.user;
  } catch (err) {
    const code = err?.code || '';
    if (
      code === 'auth/popup-blocked' ||
      code === 'auth/popup-closed-by-user' ||
      code === 'auth/cancelled-popup-request' ||
      code === 'auth/unauthorized-domain'
    ) {
      emit('vera:auth-fallback', { url: window.location.href, reason: code });
    } else {
      emit('vera:sync-status', { state: 'error', message: err?.message || 'Sign-in failed' });
    }
    throw err;
  }
}

async function signOut() {
  await fbSignOut(auth);
}

async function pushState(localState) {
  const user = auth.currentUser;
  if (!user) return false;
  const cleanPayload = {
    ownerId: user.uid,
    theme: localState.theme === 'light' ? 'light' : 'dark',
    calm: Boolean(localState.calm),
    currency: localState.currency === 'USD' ? 'USD' : 'INR',
    activePb: ['passport', 'lockdown', 'tax', 'elder'].includes(localState.activePb) ? localState.activePb : 'passport',
    subs: Array.isArray(localState.subs) ? localState.subs.slice(0, 60) : [],
    civicDone: localState.civicDone && typeof localState.civicDone === 'object' ? { ...localState.civicDone } : {},
    meds: Array.isArray(localState.meds) ? localState.meds.slice(0, 50) : [],
    markers: localState.markers && typeof localState.markers === 'object' ? { ...localState.markers } : {},
    updatedAt: serverTimestamp(),
  };
  lastRemoteJson = JSON.stringify({
    theme: cleanPayload.theme, calm: cleanPayload.calm, currency: cleanPayload.currency,
    activePb: cleanPayload.activePb, subs: cleanPayload.subs, civicDone: cleanPayload.civicDone,
    meds: cleanPayload.meds, markers: cleanPayload.markers,
  });
  emit('vera:sync-status', { state: 'syncing', message: 'Syncing…' });
  try {
    await setDoc(doc(db, 'workspaces', user.uid), cleanPayload);
    emit('vera:sync-status', { state: 'synced', message: 'Synced privately across devices' });
    return true;
  } catch (err) {
    handleFirestoreError(err, 'write', `workspaces/${user.uid}`);
  }
}

async function saveVaultNote(label, envelope) {
  const user = auth.currentUser;
  if (!user) throw new Error('Sign in with Google first to sync encrypted notes.');
  const trimmedLabel = String(label || '').trim().slice(0, 60);
  const env = String(envelope || '').trim();
  if (!trimmedLabel) throw new Error('Enter a short label for this note.');
  if (!VERA3_RE.test(env) || env.length > 32000) {
    throw new Error('Only encrypted VERA3 AES-256-GCM envelopes can be synced to the cloud.');
  }
  try {
    await addDoc(collection(db, 'vaultNotes'), {
      ownerId: user.uid,
      label: trimmedLabel,
      envelope: env,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    return true;
  } catch (err) {
    handleFirestoreError(err, 'create', 'vaultNotes');
  }
}

async function deleteVaultNote(noteId) {
  const user = auth.currentUser;
  if (!user || !noteId) return false;
  try {
    await deleteDoc(doc(db, 'vaultNotes', String(noteId)));
    return true;
  } catch (err) {
    handleFirestoreError(err, 'delete', `vaultNotes/${noteId}`);
  }
}

window.VERACloud = Object.freeze({
  signIn,
  signOut,
  pushState,
  saveVaultNote,
  deleteVaultNote,
  getUser: () => auth.currentUser,
  projectId: FIREBASE_CONFIG.projectId,
  databaseId: FIREBASE_CONFIG.firestoreDatabaseId,
});

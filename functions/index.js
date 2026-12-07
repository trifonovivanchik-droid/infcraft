const { onCall, HttpsError } = require("firebase-functions/v2/https");
const { initializeApp } = require("firebase-admin/app");
const { getFirestore, FieldValue, Timestamp } = require("firebase-admin/firestore");

initializeApp();
const db = getFirestore();
const OWNER_UID = "Mrzk1oWT3JNhhp0vnLYgvIbNwgK2";

exports.ownerGiveElement = onCall({ region: "us-central1" }, async (request) => {
  if (!request.auth) {
    throw new HttpsError("unauthenticated", "Sign in to use /give.");
  }
  if (request.auth.uid !== OWNER_UID) {
    throw new HttpsError("permission-denied", "Only the verified game owner can use /give for other players.");
  }

  const targetName = String(request.data?.targetName || "").trim();
  const element = String(request.data?.element || "").trim();
  if (!/^[A-Za-z0-9_]{3,20}$/.test(targetName)) {
    // Player names follow the game's registration rules.
    throw new HttpsError("invalid-argument", "Enter a valid player name (3–20 letters, numbers or underscores).");
  }
  if (!element || element.length > 60 || /[<>]/.test(element)) {
    throw new HttpsError("invalid-argument", "Enter a valid element name (1–60 characters).");
  }

  const usernameRef = db.collection("usernames").doc(targetName.toLowerCase());
  const usernameSnap = await usernameRef.get();
  if (!usernameSnap.exists) {
    throw new HttpsError("not-found", "Player not found. Check the exact player name.");
  }
  const targetUid = usernameSnap.data().uid;
  if (typeof targetUid !== "string" || !targetUid) {
    throw new HttpsError("failed-precondition", "This player's account record is invalid.");
  }

  const playerRef = db.collection("players").doc(targetUid);
  await db.runTransaction(async (tx) => {
    const playerSnap = await tx.get(playerRef);
    if (!playerSnap.exists) {
      throw new HttpsError("not-found", "Player profile not found.");
    }
    const data = playerSnap.data();
    const existing = Array.isArray(data.discovered) ? data.discovered : [];
    if (existing.some((item) => String(item).toLowerCase() === element.toLowerCase())) {
      throw new HttpsError("already-exists", targetName + " already has " + element + ".");
    }
    tx.update(playerRef, {
      discovered: FieldValue.arrayUnion(element),
      updatedAt: Timestamp.now()
    });
  });

  return { ok: true, message: "Added " + element + " to " + targetName + "'s cloud inventory." };
});


// Owner-only role management. Roles are stored in server-managed users/{uid} documents.
exports.setAdminRole = onCall({ region: "us-central1" }, async (request) => {
  if (!request.auth) {
    throw new HttpsError("unauthenticated", "Sign in first.");
  }
  if (request.auth.uid !== OWNER_UID) {
    throw new HttpsError("permission-denied", "Only the game OWNER can manage admins.");
  }

  const targetName = String(request.data?.targetName || "").trim();
  const action = String(request.data?.action || "").toLowerCase();
  if (!/^[A-Za-z0-9_]{3,20}$/.test(targetName) || !["add", "remove"].includes(action)) {
    throw new HttpsError("invalid-argument", "Use add/remove with a valid player name.");
  }
  const usernameSnap = await db.collection("usernames").doc(targetName.toLowerCase()).get();
  if (!usernameSnap.exists) {
    throw new HttpsError("not-found", "Player not found. Check the exact player name.");
  }
  const targetUid = usernameSnap.data().uid;
  if (typeof targetUid !== "string" || !targetUid || targetUid === OWNER_UID) {
    throw new HttpsError("failed-precondition", "The OWNER account cannot be changed.");
  }

  const userRef = db.collection("users").doc(targetUid);
  if (action === "add") {
    await userRef.set({ role: "ADMIN", name: targetName, updatedAt: FieldValue.serverTimestamp() }, { merge: true });
  } else {
    await userRef.delete();
  }
  return { ok: true, role: action === "add" ? "ADMIN" : "PLAYER", targetName };
});


// Owner-only account moderation. A ban disables the Firebase Authentication
// account and revokes existing refresh tokens; unban re-enables the account.
const { getAuth } = require("firebase-admin/auth");
exports.moderatePlayer = onCall({ region: "us-central1" }, async (request) => {
  if (!request.auth) {
    throw new HttpsError("unauthenticated", "Sign in first.");
  }
  if (request.auth.uid !== OWNER_UID) {
    throw new HttpsError("permission-denied", "Only the verified game OWNER can ban or unban players.");
  }

  const targetName = String(request.data?.targetName || "").trim();
  const action = String(request.data?.action || "").toLowerCase();
  if (!/^[A-Za-z0-9_]{3,20}$/.test(targetName) || !["ban", "unban"].includes(action)) {
    throw new HttpsError("invalid-argument", "Use /ban [player-name] or /unban [player-name].");
  }

  const usernameSnap = await db.collection("usernames").doc(targetName.toLowerCase()).get();
  if (!usernameSnap.exists) {
    throw new HttpsError("not-found", "Player not found. Check the exact registered username.");
  }
  const targetUid = usernameSnap.data().uid;
  if (typeof targetUid !== "string" || !targetUid || targetUid === OWNER_UID) {
    throw new HttpsError("failed-precondition", "The OWNER account cannot be banned or modified.");
  }

  try {
    if (action === "ban") {
      await getAuth().updateUser(targetUid, { disabled: true });
      await getAuth().revokeRefreshTokens(targetUid);
    } else {
      await getAuth().updateUser(targetUid, { disabled: false });
    }
  } catch (error) {
    if (error.code === "auth/user-not-found") {
      throw new HttpsError("not-found", "The player's Firebase account no longer exists.");
    }
    throw new HttpsError("internal", "Firebase could not update this player's account.");
  }

  await db.collection("moderation").doc(targetUid).set({
    status: action === "ban" ? "BANNED" : "ACTIVE",
    playerName: targetName,
    updatedAt: FieldValue.serverTimestamp(),
    updatedBy: request.auth.uid
  }, { merge: true });

  return { ok: true, action, targetName };
});

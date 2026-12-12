// OPTIONAL but recommended: make the audit log append-only at the DATABASE level.
// Creates a user that can only insert and read audit rows (no update, no delete, no drop),
// so even a compromised backend cannot rewrite history.
//
// Run once, as a MongoDB admin, with mongosh:
//     mongosh --file scripts/mongo-append-only.js
// Then set in backend/.env:
//     MONGODB_URI=mongodb://agentgate_app:<password>@127.0.0.1:27017/agentgate?authSource=agentgate
const dbName = "agentgate";
const ag = db.getSiblingDB(dbName);
if (!ag.getCollectionNames().includes("audit")) ag.createCollection("audit");
ag.audit.createIndex({ seq: 1 }, { unique: true });
ag.createRole({
  role: "auditAppendOnly",
  privileges: [{ resource: { db: dbName, collection: "audit" }, actions: ["insert", "find"] }],
  roles: [],
});
ag.createUser({ user: "agentgate_app", pwd: passwordPrompt(), roles: ["auditAppendOnly"] });
print("Done. Remember to enable authorization in mongod.conf (security.authorization: enabled).");

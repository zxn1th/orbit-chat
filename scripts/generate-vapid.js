const webPush = require("web-push");

const keys = webPush.generateVAPIDKeys();
console.log("# Add these values to the Orbit server environment:\n");
console.log("VAPID_SUBJECT=mailto:admin@example.com");
console.log(`VAPID_PUBLIC_KEY=${keys.publicKey}`);
console.log(`VAPID_PRIVATE_KEY=${keys.privateKey}`);

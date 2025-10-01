<!DOCTYPE html>
<html lang="en">

<head>
    <meta charset="utf-8">
    <meta name="csrf-token" content="{{ csrf_token() }}">
    <title>Secure Key Exchange Demo</title>
</head>

<body>

    <h2>Secure Key Exchange</h2>

    <p>Decrypted Secret Key: <span id="decrypted-key"></span></p>

    <script src="https://cdnjs.cloudflare.com/ajax/libs/crypto-js/4.2.0/crypto-js.min.js"></script>

    <script>
        let publicKeyPem = null;
        let privateKey = null;
        let encryptedSecretKey = null;
        let decryptedSecretKey = null;

        const DATABASE_NAME = "simmab";
        const KEY_NAME = "appVersion";
        const KEY_NAME2 = "webVersion";
        const NAME = "CenprivateKey";
        const deviceId = "MY_TEST_DEVICE_ID";

        // IndexedDB helpers
        function manageIndexedDB(storeName, mode, callback) {
            return new Promise((resolve, reject) => {
                const request = indexedDB.open(DATABASE_NAME, 1);
                request.onupgradeneeded = (e) => {
                    const db = e.target.result;
                    if (!db.objectStoreNames.contains(storeName)) {
                        db.createObjectStore(storeName);
                    }
                };
                request.onsuccess = (e) => {
                    const db = e.target.result;
                    if (!db.objectStoreNames.contains(storeName)) {
                        console.error(`❌ ObjectStore "${storeName}" پیدا نشد`);
                        resolve(null);
                        return;
                    }
                    const tx = db.transaction(storeName, mode);
                    const store = tx.objectStore(storeName);
                    callback(store, resolve, reject);
                };

                request.onerror = reject;
            });
        }

        async function saveToIndexedDB(name, key, data) {
            return manageIndexedDB(name, "readwrite", (store, resolve, reject) => {
                const req = store.put(data, key);
                req.onsuccess = () => resolve(true);
                req.onerror = reject;
            });
        }

        async function loadFromIndexedDB(name, key) {
            return manageIndexedDB(name, "readonly", (store, resolve, reject) => {
                const req = store.get(key);
                req.onsuccess = () => resolve(req.result || null);
                req.onerror = reject;
            });
        }

        async function deleteKeyFromIndexedDB(name, key) {
            return manageIndexedDB(name, "readwrite", (store, resolve, reject) => {
                const req = store.delete(key);
                req.onsuccess = () => resolve(true);
                req.onerror = reject;
            });
        }

        // Base64 helpers
        function ab2str(buf) {
            return btoa(String.fromCharCode.apply(null, new Uint8Array(buf)));
        }

        function str2ab(str) {
            const binary = atob(str);
            const bytes = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i++) {
                bytes[i] = binary.charCodeAt(i);
            }
            return bytes.buffer;
        }

        // Encrypt/Decrypt with deviceId
        function encryptWithDeviceId(data) {
            return CryptoJS.AES.encrypt(data, deviceId).toString();
        }

        function decryptWithDeviceId(ciphertext) {
            const bytes = CryptoJS.AES.decrypt(ciphertext, deviceId);
            return bytes.toString(CryptoJS.enc.Utf8);
        }

        // ذخیره کلید خصوصی رمزگذاری‌شده
        async function saveEncryptedPrivateKey(privateKey) {
            const exported = await crypto.subtle.exportKey("pkcs8", privateKey);
            const base64Key = ab2str(exported);
            const encrypted = encryptWithDeviceId(base64Key);
            await saveToIndexedDB(NAME, KEY_NAME, encrypted);
        }

        // بارگذاری و رمزگشایی کلید خصوصی
        async function loadEncryptedPrivateKey() {
            const encrypted = await loadFromIndexedDB(NAME, KEY_NAME);
            if (!encrypted) return null;

            const decryptedBase64 = decryptWithDeviceId(encrypted);
            const pkcs8 = str2ab(decryptedBase64);

            return crypto.subtle.importKey(
                "pkcs8",
                pkcs8, {
                    name: "RSA-OAEP",
                    hash: "SHA-256"
                },
                true,
                ["decrypt"]
            );
        }

        // تولید جفت کلید
        async function generateKeys() {
            let privateKey = await loadEncryptedPrivateKey();
            const encKey = await loadFromIndexedDB(NAME, KEY_NAME2);
            let encryptedSecretKey = encKey ? base64ToArrayBuffer(encKey) : null;

            if (!privateKey || !encryptedSecretKey) {
                const keyPair = await window.crypto.subtle.generateKey({
                        name: "RSA-OAEP",
                        modulusLength: 2048,
                        publicExponent: new Uint8Array([1, 0, 1]),
                        hash: "SHA-256",
                    },
                    true,
                    ["encrypt", "decrypt"]
                );
                privateKey = keyPair.privateKey;
                await saveEncryptedPrivateKey(privateKey);

                const spki = await window.crypto.subtle.exportKey("spki", keyPair.publicKey);
                const b64 = window.btoa(String.fromCharCode(...new Uint8Array(spki)));
                publicKeyPem =
                    `-----BEGIN PUBLIC KEY-----\n${b64.match(/.{1,64}/g).join("\n")}\n-----END PUBLIC KEY-----`;

                const csrfToken = document.querySelector('meta[name="csrf-token"]').content;

                const res = await fetch('/get-secret-key', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-CSRF-TOKEN': csrfToken
                    },
                    body: JSON.stringify({
                        public_key: publicKeyPem
                    })
                });

                const data = await res.json();
                await saveToIndexedDB(NAME, KEY_NAME2, data.encryptedKey);
                encryptedSecretKey = base64ToArrayBuffer(data.encryptedKey);
            }
            if (encryptedSecretKey && privateKey) {
                try {
                    const decryptedBuffer = await window.crypto.subtle.decrypt({
                            name: "RSA-OAEP"
                        },
                        privateKey,
                        encryptedSecretKey
                    );
                    decryptedSecretKey = new TextDecoder().decode(decryptedBuffer);
                    document.getElementById('decrypted-key').innerText = decryptedSecretKey;
                    console.log("Decrypted Secret Key:", decryptedSecretKey);
                } catch (err) {
                    console.error("Decryption failed:", err);
                    await deleteKeyFromIndexedDB(NAME, KEY_NAME);
                    await deleteKeyFromIndexedDB(NAME, KEY_NAME2);
                    await generateKeys();
                    await requestSecretKey();
                }
                return;
            }
        }

        function base64ToArrayBuffer(base64) {
            const binary = atob(base64);
            const bytes = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
            return bytes.buffer;
        }

        // اجرای خودکار توابع هنگام بارگذاری صفحه
        window.addEventListener('DOMContentLoaded', async () => {
            await generateKeys();
            //   await requestSecretKey();
        });
    </script>

</body>

</html>

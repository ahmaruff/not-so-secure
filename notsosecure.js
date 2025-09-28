/** * Converts a base64 string to a Uint8Array (for importing the key).
 * * @param {string} base64 - The base64-encoded string. 
 * @returns {Uint8Array} The raw binary data as a Uint8Array.
 * */
function base64ToUint8Array(base64) {
	const binaryString = atob(base64);
	const len = binaryString.length;
	const bytes = new Uint8Array(len);
	for (let i = 0; i < len; i++) {
		bytes[i] = binaryString.charCodeAt(i);
	}
	return bytes;
}

/** * Converts an ArrayBuffer to a base64 string (for outputting ciphertext and IV).
 * @param {ArrayBuffer} buffer - The binary data as an ArrayBuffer or TypedArray.
 * @returns {string} The base64-encoded string.
 * */
function arrayBufferToBase64(buffer) {
	let binary = '';
	const bytes = new Uint8Array(buffer);
	const len = bytes.byteLength;
	for (let i = 0; i < len; i++) {
		binary += String.fromCharCode(bytes[i]);
	}
	return btoa(binary);
}

/**
 * Securely derives a 256-bit AES-GCM key from a password and a salt (IV).
 * @param {string} password - The user's password string.
 * @param {Uint8Array} salt - The unique salt (in this case, the IV).
 * @returns {Promise<CryptoKey>} The derived AES-GCM key.
 */
async function deriveKeyFromPassword(password, salt) {
	const encodedPassword = new TextEncoder().encode(password);

	const baseKey = await crypto.subtle.importKey(
		"raw",
		encodedPassword,
		"PBKDF2",
		false,
		["deriveKey"]
	);

	const derivedKey = await crypto.subtle.deriveKey(
		{
			name: "PBKDF2",
			salt: salt,
			iterations: 200000,
			hash: "SHA-256",
		},
		baseKey,
		{ name: "AES-GCM", length: 256 },
		true,
		["encrypt", "decrypt"]
	);

	return derivedKey;
}


/** This function is for data encryption
 * @param {string} plaintext - the data you want to be encrypted
 * @param {string} password - user's password
 * @returns {Promise<string>} - The ciphertext and IV, concatenated as "ciphertext_base64;iv_base64"
 * */
async function enc(plaintext, password) {
	const iv = crypto.getRandomValues(new Uint8Array(12));

	const secretKey = await deriveKeyFromPassword(password, iv);

	const encodedPlainText = new TextEncoder().encode(plaintext);

	const cipherText = await crypto.subtle.encrypt({
		name: 'AES-GCM',
		iv: iv
	}, secretKey, encodedPlainText);

	const cipherString = arrayBufferToBase64(cipherText);
	const ivString = arrayBufferToBase64(iv);

	const combinedString = `${cipherString};${ivString}`;

	return combinedString;
}

/** This function is for data decryption (Browser-Compatible)
 * @param {string} encryptedData - The combined string: "ciphertext_base64;iv_base64"
 * @param {string} password - user's password
 * @returns {Promise<string>} The decrypted plaintext string.
 * @throws {Error} Throws an error if decryption fails (e.g., bad key, bad IV, corrupted data).
 * */
async function dec(encryptedData, password) {
	const parts = encryptedData.split(';');
	if (parts.length !== 2) {
		throw new Error("Invalid encrypted data format. Expected 'ciphertext;iv'.");
	}
	const [cipherString, ivString] = parts;

	const cipherText = base64ToUint8Array(cipherString);
	const iv = base64ToUint8Array(ivString);
	const secretKey = await deriveKeyFromPassword(password, iv);

	try {
		const decryptedContent = await crypto.subtle.decrypt({
			name: 'AES-GCM',
			iv: iv
		}, secretKey, cipherText);

		const plaintext = new TextDecoder().decode(decryptedContent);

		return plaintext;

	} catch (e) {
		console.error("Decryption failed:", e);
		throw new Error("Data could not be decrypted. Check key and data integrity.");
	}
}


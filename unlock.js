(() => {
  'use strict';

  const form = document.querySelector('form');
  const input = document.querySelector('#password');
  const button = form.querySelector('button');
  const status = document.querySelector('#status');
  const localOrigin = location.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
  const encoder = new TextEncoder();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let sealedAccess;
  let deck;

  function showStatus(message, error = false) {
    status.textContent = message;
    status.toggleAttribute('data-error', error);
  }

  async function loadEncrypted(path, magic) {
    const response = await fetch(path, { credentials: 'omit' });
    if (!response.ok) throw new Error('Encrypted file download failed');
    const bytes = new Uint8Array(await response.arrayBuffer());
    if (bytes.length <= 48 || decoder.decode(bytes.subarray(0, 4)) !== magic) {
      throw new Error('Invalid encrypted file format');
    }
    return bytes;
  }

  async function decrypt(password, bytes) {
    const material = await crypto.subtle.importKey('raw', password, 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({
      name: 'PBKDF2',
      salt: bytes.subarray(4, 20),
      iterations: 900000,
      hash: 'SHA-256',
    }, material, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.subarray(20, 32) }, key, bytes.subarray(32));
  }

  if (!window.isSecureContext || !globalThis.crypto?.subtle || (location.protocol !== 'https:' && !localOrigin)) {
    showStatus('Откройте эту ссылку по HTTPS в современном браузере.', true);
    return;
  }
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (button.disabled || !input.value) return;

    const password = encoder.encode(input.value);
    input.value = '';
    input.disabled = true;
    button.disabled = true;
    input.removeAttribute('aria-invalid');
    showStatus('Открываю презентацию…');

    let html;
    let deckSecret;
    try {
      // The password opens the access envelope; its recovered key opens the existing deck.
      sealedAccess ??= await loadEncrypted('./access.bin', 'MDA1');
      const access = new Uint8Array(await decrypt(password, sealedAccess));
      try {
        if (access.length !== 32) throw new Error('Invalid access envelope');
        deckSecret = new Uint8Array(access.length + 1 + password.length);
        deckSecret.set(access);
        deckSecret.set(password, access.length + 1);
      } finally {
        access.fill(0);
      }
      deck ??= await loadEncrypted('./deck.bin', 'MDP1');
      html = decoder.decode(await decrypt(deckSecret, deck));
    } catch (error) {
      if (error.name === 'OperationError') {
        input.setAttribute('aria-invalid', 'true');
        showStatus('Неверный пароль. Попробуйте ещё раз.', true);
      } else {
        showStatus('Не удалось загрузить презентацию. Попробуйте ещё раз.', true);
      }
      input.disabled = false;
      button.disabled = false;
      input.focus();
      return;
    } finally {
      password.fill(0);
      deckSecret?.fill(0);
    }

    // The presentation uses its own fragments for the start screen and slide navigation.
    history.replaceState(null, '', location.pathname + location.search);
    document.open();
    document.write(html);
    document.close();
  });

  input.disabled = false;
  button.disabled = false;
})();

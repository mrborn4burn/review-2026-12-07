(() => {
  'use strict';

  const form = document.querySelector('form');
  const input = document.querySelector('#password');
  const button = form.querySelector('button');
  const status = document.querySelector('#status');
  const localOrigin = location.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
  const accessKey = /^#access=([A-Za-z0-9_-]{32})$/.exec(location.hash)?.[1];
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let deck;

  function showStatus(message, error = false) {
    status.textContent = message;
    status.toggleAttribute('data-error', error);
  }

  async function loadDeck() {
    if (deck) return deck;
    const response = await fetch('./deck.bin', { credentials: 'omit' });
    if (!response.ok) throw new Error('Deck download failed');
    const bytes = new Uint8Array(await response.arrayBuffer());
    if (bytes.length <= 48 || decoder.decode(bytes.subarray(0, 4)) !== 'MDP1') {
      throw new Error('Invalid deck format');
    }
    deck = bytes;
    return deck;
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
  if (!accessKey) {
    showStatus('Откройте полную ссылку на презентацию.', true);
    return;
  }

  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (button.disabled || !input.value) return;

    const password = new TextEncoder().encode(`${accessKey}\u0000${input.value}`);
    input.value = '';
    input.disabled = true;
    button.disabled = true;
    input.removeAttribute('aria-invalid');
    showStatus('Открываю презентацию…');

    let html;
    try {
      const bytes = await loadDeck();
      const decrypted = await decrypt(password, bytes);
      html = decoder.decode(decrypted);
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

(() => {
  const form = document.querySelector('[data-public-request-form]');
  if (!form) return;

  const phoneInput = form.querySelector('[data-phone-input]');
  const phoneError = form.querySelector('[data-phone-error]');
  const dateInput = form.querySelector('[data-date-input]');
  const dateError = form.querySelector('[data-date-error]');

  if (!phoneInput || !dateInput) return;

  const phoneMessage = 'Введите корректный номер телефона';
  const dateMessage = 'Выберите корректную дату';
  const pastDateMessage = 'Нельзя выбрать прошедшую дату';
  const blockedDateKeys = new Set(['Tab', 'Shift', 'Control', 'Alt', 'Meta', 'Escape']);

  const todayValue = () => {
    const now = new Date();
    const year = String(now.getFullYear());
    const month = String(now.getMonth() + 1).padStart(2, '0');
    const day = String(now.getDate()).padStart(2, '0');
    return `${year}-${month}-${day}`;
  };

  const extractPhoneDigits = (value) => {
    const digits = String(value || '').replace(/\D/g, '');
    if (!digits) return '';
    if (digits.startsWith('7') || digits.startsWith('8')) {
      return digits.slice(1, 11);
    }
    return digits.slice(0, 10);
  };

  const formatPhone = (digits) => {
    const cleanDigits = String(digits || '').replace(/\D/g, '').slice(0, 10);
    let formatted = '+7';

    if (cleanDigits.length > 0) {
      formatted += ` (${cleanDigits.slice(0, Math.min(3, cleanDigits.length))}`;
    }
    if (cleanDigits.length >= 3) {
      formatted += ')';
    }
    if (cleanDigits.length > 3) {
      formatted += ` ${cleanDigits.slice(3, Math.min(6, cleanDigits.length))}`;
    }
    if (cleanDigits.length > 6) {
      formatted += `-${cleanDigits.slice(6, Math.min(8, cleanDigits.length))}`;
    }
    if (cleanDigits.length > 8) {
      formatted += `-${cleanDigits.slice(8, 10)}`;
    }

    return formatted;
  };

  const setFieldError = (input, errorNode, message) => {
    input.setCustomValidity(message || '');
    if (message) {
      input.setAttribute('aria-invalid', 'true');
    } else {
      input.removeAttribute('aria-invalid');
    }
    if (errorNode) {
      errorNode.textContent = message || '';
    }
  };

  const validatePhone = (force = false) => {
    const digits = extractPhoneDigits(phoneInput.value);
    phoneInput.value = formatPhone(digits);

    if (!force && digits.length === 0) {
      setFieldError(phoneInput, phoneError, '');
      return true;
    }

    const message = digits.length === 10 ? '' : phoneMessage;
    setFieldError(phoneInput, phoneError, message);
    return !message;
  };

  const validateDate = (force = false) => {
    const minDate = todayValue();
    dateInput.min = minDate;

    if (!force && !dateInput.value) {
      setFieldError(dateInput, dateError, '');
      return true;
    }

    let message = '';
    if (!dateInput.value) {
      message = dateMessage;
    } else if (dateInput.value < minDate) {
      message = pastDateMessage;
    }

    setFieldError(dateInput, dateError, message);
    return !message;
  };

  const openDatePicker = () => {
    if (typeof dateInput.showPicker !== 'function') return;
    try {
      dateInput.showPicker();
    } catch (error) {
      // Ignore browsers that block showPicker outside trusted interactions.
    }
  };

  phoneInput.addEventListener('focus', () => {
    if (!phoneInput.value) {
      phoneInput.value = '+7';
    }
  });
  phoneInput.addEventListener('input', () => {
    validatePhone(false);
  });
  phoneInput.addEventListener('blur', () => {
    validatePhone(true);
  });
  phoneInput.addEventListener('invalid', () => {
    validatePhone(true);
  });

  dateInput.addEventListener('keydown', (event) => {
    if (blockedDateKeys.has(event.key)) return;
    event.preventDefault();
    openDatePicker();
  });
  dateInput.addEventListener('paste', (event) => {
    event.preventDefault();
  });
  dateInput.addEventListener('drop', (event) => {
    event.preventDefault();
  });
  dateInput.addEventListener('beforeinput', (event) => {
    if (event.inputType && event.inputType.startsWith('insert')) {
      event.preventDefault();
    }
  });
  dateInput.addEventListener('focus', openDatePicker);
  dateInput.addEventListener('click', openDatePicker);
  dateInput.addEventListener('change', () => {
    validateDate(true);
  });
  dateInput.addEventListener('blur', () => {
    validateDate(true);
  });
  dateInput.addEventListener('invalid', () => {
    validateDate(true);
  });

  form.addEventListener('submit', (event) => {
    const isPhoneValid = validatePhone(true);
    const isDateValid = validateDate(true);

    if (isPhoneValid && isDateValid) return;

    event.preventDefault();
    if (!isPhoneValid) {
      phoneInput.focus();
      return;
    }

    dateInput.focus();
    openDatePicker();
  });

  phoneInput.value = phoneInput.value ? formatPhone(extractPhoneDigits(phoneInput.value)) : '+7';
  dateInput.min = todayValue();
  setFieldError(phoneInput, phoneError, '');
  setFieldError(dateInput, dateError, '');
})();

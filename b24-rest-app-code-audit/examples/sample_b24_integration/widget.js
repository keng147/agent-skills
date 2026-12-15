// Пример проблемного JS-виджета Битрикс24 (BX24)
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

function loadContacts() {
  BX24.callMethod('crm.contact.list', { filter: { TYPE_ID: 'CLIENT' } }, (res) => {
    const contacts = res.data();
    contacts.forEach((c) => {
      BX24.callMethod('crm.contact.update', { id: c.ID, fields: { OPENED: 'Y' } });
    });
  });
}

loadContacts();

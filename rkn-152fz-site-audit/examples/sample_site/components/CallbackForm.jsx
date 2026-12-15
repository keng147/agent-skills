import React from "react";

export function CallbackForm() {
  return (
    <form action="/api/callback" method="post">
      <input type="text" name="client_name" placeholder="Ваше имя" />
      <input type="tel" name="phone" placeholder="Телефон" />
      <label>
        <input type="checkbox" name="pdn_consent" defaultChecked />
        Согласие на обработку данных
      </label>
      <button type="submit">Перезвоните мне</button>
    </form>
  );
}

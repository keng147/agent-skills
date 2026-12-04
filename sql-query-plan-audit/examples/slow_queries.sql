-- Синтетический пример медленных SQL-запросов (обезличенные таблицы)

SELECT *
FROM orders_archive o
WHERE LOWER(o.customer_email) = 'demo@example.test'
  AND o.comment ILIKE '%срочно%'
  AND o.customer_id NOT IN (
      SELECT b.customer_id
      FROM blocked_customers b
  )
ORDER BY o.created_at DESC;

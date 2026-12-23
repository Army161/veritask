export function Toolbar({ onSave }) {
  return (
    <div>
      <button onClick={onSave}>Save</button>
      <a href="/docs">Learn more</a>
      <img src="/logo.png" alt="Acme Shop logo" />
    </div>
  );
}

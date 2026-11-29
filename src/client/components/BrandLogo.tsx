export function BrandLogo({ className = 'h-6 w-6' }: { className?: string }) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.9"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      {/* Antennae */}
      <path d="M10.2 5.8C10 4.3 9 3.6 7.8 3.6" />
      <path d="M13.8 5.8C14 4.3 15 3.6 16.2 3.6" />
      {/* Head */}
      <path d="M8.7 9.2V8.2a3.3 3.3 0 0 1 6.6 0v1" />
      {/* Body shell */}
      <path d="M7.2 10.6c0-.8.6-1.4 1.4-1.4h6.8c.8 0 1.4.6 1.4 1.4v4.6a4.8 4.8 0 0 1-9.6 0v-4.6Z" />
      {/* Center split */}
      <path d="M12 13v7" />
      {/* Left legs */}
      <path d="M7.2 11.4H5.7c-.8 0-1.3-.4-1.6-1.1L3.4 8.5" />
      <path d="M7.2 14.3H2.6" />
      <path d="M7.2 17.2H5.7c-.8 0-1.3.4-1.6 1.1l-.7 1.8" />
      {/* Right legs */}
      <path d="M16.8 11.4h1.5c.8 0 1.3-.4 1.6-1.1l.7-1.8" />
      <path d="M16.8 14.3h4.6" />
      <path d="M16.8 17.2h1.5c.8 0 1.3.4 1.6 1.1l.7 1.8" />
    </svg>
  );
}

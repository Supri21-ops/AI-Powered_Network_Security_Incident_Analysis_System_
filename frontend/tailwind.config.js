/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        canvas: "#F5F7FA",
        sidebar: "#172334",
        ink: "#202B3C",
        muted: "#687588",
        surface: "#FFFFFF",
        accent: "#2563EB",
        success: "#16A36A",
        warning: "#D99A21",
        critical: "#DC4444",
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "-apple-system", "Segoe UI", "Roboto", "sans-serif"],
      },
    },
  },
  plugins: [],
};

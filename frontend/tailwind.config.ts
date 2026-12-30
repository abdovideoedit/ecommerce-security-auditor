import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./app/**/*.{ts,tsx}", "./components/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        primary: "#003B8E",
        secondary: "#15558A",
        accent: "#2872A6",
        ink: "#0B1220",
        surface: "#17243A",
        line: "#22334F",
        critical: "#B42318",
        high: "#D92D20",
        medium: "#DC6803",
        low: "#0F7B6C",
        info: "#5B6B84",
      },
      fontFamily: {
        sans: ["system-ui", "Segoe UI", "Tahoma", "sans-serif"],
      },
    },
  },
  plugins: [],
};
export default config;

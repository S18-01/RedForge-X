import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  /* config options here */
  async rewrites() {
    // Local development only. Never expose the scanner proxy on a public deployment.
    if (process.env.NODE_ENV !== "development") return [];
    return [{
      source: "/api/scans/:path*",
      destination: "http://127.0.0.1:8000/api/scans/:path*",
    }];
  },
  cacheComponents: true,
  partialPrefetching: true,
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
};

export default nextConfig;


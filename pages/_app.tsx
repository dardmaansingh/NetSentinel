import type { AppProps } from 'next/app';
import Head from 'next/head';
import NextLayout from '@/components/layout/NextLayout';
import '@/styles/globals.css';

export default function App({ Component, pageProps }: AppProps) {
  return (
    <>
      <Head>
        <title>NetSentinel — SOC Security Gateway & Wireless Monitor</title>
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <link rel="icon" href="/favicon.ico" />
      </Head>
      <NextLayout>
        <Component {...pageProps} />
      </NextLayout>
    </>
  );
}

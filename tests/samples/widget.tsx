import React from 'react';

export function Comment({ body }: { body: string }) {
  const html = { __html: body };
  return <div className="c" dangerouslySetInnerHTML={html} onClick={() => window.open(location.hash.slice(1))} />;
}

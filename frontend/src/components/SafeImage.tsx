import { useState, type ImgHTMLAttributes } from 'react';

type SafeImageProps = ImgHTMLAttributes<HTMLImageElement> & {
  fallbackLabel?: string;
};

/**
 * Renders an image with graceful fallback if loading fails,
 * preventing broken-image icons while preserving layout aspect ratio.
 */
export function SafeImage({
  src,
  alt = '',
  className = '',
  fallbackLabel,
  onLoad,
  onError,
  ...rest
}: SafeImageProps) {
  const [failed, setFailed] = useState(false);

  if (failed || !src) {
    return (
      <div
        className={`dx-img-fallback ${className}`.trim()}
        role={alt ? 'img' : undefined}
        aria-label={alt || undefined}
        aria-hidden={alt ? undefined : rest['aria-hidden']}
      >
        {fallbackLabel ? <span>{fallbackLabel}</span> : null}
      </div>
    );
  }

  return (
    <img
      src={src}
      alt={alt}
      className={className}
      decoding="async"
      onLoad={onLoad}
      onError={(e) => {
        setFailed(true);
        onError?.(e);
      }}
      {...rest}
    />
  );
}

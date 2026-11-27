export function WorkspaceSkeleton() {
  return (
    <div className="space-y-5" aria-busy="true" aria-label="Loading workspace">
      <section className="panel-surface rounded-2xl grid grid-cols-2 md:grid-cols-4 divide-x overflow-hidden">
        {[0, 1, 2, 3].map((idx) => (
          <div key={idx} className="px-5 py-4 space-y-2.5">
            <div className="skeleton-bar h-3 w-16" />
            <div className="skeleton-bar h-7 w-20" />
          </div>
        ))}
      </section>
      <section className="panel-surface rounded-2xl overflow-hidden">
        <div className="px-5 py-3.5 border-b flex items-center justify-between">
          <div className="skeleton-bar h-4 w-36" />
          <div className="skeleton-bar h-3 w-16" />
        </div>
        <div className="divide-y">
          {[0, 1, 2].map((row) => (
            <div key={row} className="px-5 py-3.5 flex items-center justify-between gap-4">
              <div className="flex items-center gap-3 flex-1 min-w-0">
                <div className="skeleton-bar w-5 h-5 rounded-full shrink-0" />
                <div className="space-y-1.5 flex-1">
                  <div className="skeleton-bar h-3.5 w-48 max-w-full" />
                  <div className="skeleton-bar h-2.5 w-32" />
                </div>
              </div>
              <div className="skeleton-bar h-5 w-16 rounded-full" />
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}

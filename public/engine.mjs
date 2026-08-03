export const LIMIT = 64 * 1024 * 1024
export const rules = [
  ['Writable executable section', 35, 'A section permits both writing and execution. Some legitimate runtimes also require this.'],
  ['High section entropy', 20, 'At least one section of 1 KiB or more exceeds 7.3 bits/byte. Compressed resources can trigger this.'],
  ['Unmapped entry point', 20, 'A nonzero entry point falls outside the declared executable sections.'],
  ['ASLR flag absent', 10, 'The optional header does not declare dynamic base support.'],
  ['DEP flag absent', 10, 'The image does not declare NX compatibility.'],
  ['No executable section', 5, 'No section declares execute permission. Resource-only libraries can be valid.']
]

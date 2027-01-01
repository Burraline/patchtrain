- **Plans:** the brief now tells a container image to be rebuilt (a newer
  base image or a build step for OS packages, a newer release or removal
  for a program, never an edit of files inside a program), and a host to
  use the package manager that installed each package, in place of
  "Change only these dependency versions", which stays for a repository.
  Each asset also gets a `Left out:` line that counts the findings the plan
  does not list, such as OS packages, and says why (V4-D84, V4-D85).

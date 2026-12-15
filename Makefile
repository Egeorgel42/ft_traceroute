CC=gcc
CFLAGS=-Wall -Wextra -Werror -g3 -DDEBUG -fsanitize=address
IFLAGS=-I.
LFLAGS=

SRCS=				\
main.c				\
traceroute.c		\

OBJS=$(SRCS:.c=.o)

NAME=ft_traceroute

all: $(NAME)

$(NAME): $(OBJS)
	$(CC) $(CFLAGS) $(IFLAGS) -o $@ $^ $(LFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) $(IFLAGS) -c $< -o $@

release: CFLAGS += -O3 -DNDEBUG
release: re

clean:
	rm -f $(OBJS)

fclean: clean
	rm -f $(NAME)

re: fclean all

.PHONY: all clean fclean re